//! Cloudflare R2 storage for downloaded attachments (this fork only).
//!
//! An attachment is kept in R2 exactly as WhatsApp keeps it: encrypted with the message's own
//! media key, under the hash of that ciphertext. The bucket never holds a readable file or a key,
//! and the archive, which holds the keys, stays the only way to open what is there. Requests are
//! signed with AWS Signature Version 4, which R2 speaks, over the proxy-aware HTTP agent.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use whatsapp_rust::download::MediaType;
use whatsapp_rust::wacore::download::{DownloadUtils, Downloadable};
use whatsapp_rust::wacore::upload::MediaEncryptor;
use zeroize::Zeroizing;

/// The keyring entry of the secret access key: one bucket serves every account.
const KEYRING_NAME: &str = "r2-secret-access-key";
/// R2 has a single region, which SigV4 names `auto`.
const REGION: &str = "auto";
/// Folder in the bucket for attachments.
const MEDIA_PREFIX: &str = "media/";
/// The object the connection test writes and removes again.
const PROBE_PREFIX: &str = "zapfast-probe-";
/// The hash of an empty body, signed for requests that send none.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Where a test or a save in the Settings form stands. Set by its thread, read by the view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Idle,
    Busy,
    Tested,
    Saved,
    Failed(String),
}

/// The Settings form: the fields being typed, apart from what is saved until Save.
#[derive(Default)]
pub struct Form {
    /// Filled from Settings the first time the section is drawn.
    pub opened: bool,
    pub draft: R2Settings,
    /// A new secret access key; empty keeps the one already in the keyring.
    pub secret: Zeroizing<String>,
    pub status: std::sync::Arc<std::sync::Mutex<Status>>,
    /// A save finished writing the keyring: the accounts take the new settings next frame.
    pub apply_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Form {
    pub fn status(&self) -> Status {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn set(status: &std::sync::Mutex<Status>, value: Status) {
        *status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = value;
    }

    /// Writes, reads back and removes a probe object with the form's fields, off the UI thread.
    pub fn test(&mut self, repaint: impl Fn() + Send + 'static) {
        let (draft, typed, status) = (self.draft.clone(), self.secret.clone(), self.status.clone());
        Self::set(&status, Status::Busy);
        std::thread::spawn(move || {
            let secret = if typed.trim().is_empty() {
                load_secret().ok().flatten().unwrap_or_default()
            } else {
                typed
            };
            let result = Bucket::new(&draft, secret).and_then(|bucket| bucket.test());
            Self::set(
                &status,
                match result {
                    Ok(()) => Status::Tested,
                    Err(error) => Status::Failed(error),
                },
            );
            repaint();
        });
    }

    /// Keeps a newly typed secret in the keyring off the UI thread, then marks the settings for
    /// the accounts.
    pub fn save_secret(&mut self, repaint: impl Fn() + Send + 'static) {
        let typed = std::mem::take(&mut self.secret);
        let (status, pending) = (self.status.clone(), self.apply_pending.clone());
        Self::set(&status, Status::Busy);
        std::thread::spawn(move || {
            let saved = if typed.trim().is_empty() {
                Ok(())
            } else {
                save_secret(typed.trim())
            };
            Self::set(
                &status,
                match saved {
                    Ok(()) => Status::Saved,
                    Err(error) => Status::Failed(error),
                },
            );
            pending.store(true, std::sync::atomic::Ordering::Relaxed);
            repaint();
        });
    }
}

/// What Settings keeps about the bucket. The secret access key is not here: it lives in the OS
/// keyring.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct R2Settings {
    /// Uploads new downloads and fetches attachments from the bucket first.
    pub enabled: bool,
    /// The Cloudflare account id, the first label of `<id>.r2.cloudflarestorage.com`.
    pub account_id: String,
    pub bucket: String,
    pub access_key_id: String,
    /// How much of the attachment cache stays on this computer once a copy is in the bucket, in
    /// whole gigabytes. Zero keeps everything.
    pub local_cache_gb: u32,
}

impl R2Settings {
    /// Whether every field a request needs is filled in.
    pub fn is_complete(&self) -> bool {
        !self.account_id.trim().is_empty()
            && !self.bucket.trim().is_empty()
            && !self.access_key_id.trim().is_empty()
    }

    /// The local cache's limit in bytes, or `None` to keep everything.
    pub fn local_limit(&self) -> Option<u64> {
        (self.local_cache_gb > 0).then(|| u64::from(self.local_cache_gb) * 1024 * 1024 * 1024)
    }
}

/// A bucket ready for requests: the settings and the secret read from the keyring.
#[derive(Clone)]
pub struct Bucket {
    host: String,
    bucket: String,
    access_key_id: String,
    secret: Zeroizing<String>,
}

impl std::fmt::Debug for Bucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bucket")
            .field("host", &self.host)
            .field("bucket", &self.bucket)
            .finish_non_exhaustive()
    }
}

impl Bucket {
    pub fn new(settings: &R2Settings, secret: Zeroizing<String>) -> Result<Self, String> {
        if !settings.is_complete() || secret.trim().is_empty() {
            return Err("Fill in the account id, bucket, access key id and secret".to_owned());
        }
        let account = settings.account_id.trim();
        if !account.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("The account id has only letters and digits".to_owned());
        }
        let bucket = settings.bucket.trim();
        if !bucket
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err("A bucket name has only lowercase letters, digits and hyphens".to_owned());
        }
        Ok(Self {
            host: format!("{account}.r2.cloudflarestorage.com"),
            bucket: bucket.to_owned(),
            access_key_id: settings.access_key_id.trim().to_owned(),
            secret: Zeroizing::new(secret.trim().to_owned()),
        })
    }

    /// The bucket from the settings and the keyring, when R2 is on and complete.
    pub fn configured(settings: &R2Settings) -> Option<Self> {
        if !settings.enabled || !settings.is_complete() {
            return None;
        }
        let secret = load_secret().ok().flatten()?;
        Self::new(settings, secret).ok()
    }

    fn path(&self, key: &str) -> String {
        format!("/{}/{}", self.bucket, uri_encode(key, false))
    }

    /// The headers that sign a request whose body hashes to `payload` (lowercase hex). The hash
    /// is signed too, so a body changed on the way is refused.
    fn signed(&self, method: &str, key: &str, payload: &str) -> Vec<(&'static str, String)> {
        let date = AmzDate::from(SystemTime::now());
        let path = self.path(key);
        let headers = [
            ("host", self.host.clone()),
            ("x-amz-content-sha256", payload.to_owned()),
            ("x-amz-date", date.stamp.clone()),
        ];
        let authorization = authorization(
            &Credentials {
                access_key_id: &self.access_key_id,
                secret: &self.secret,
                region: REGION,
            },
            &date,
            method,
            &path,
            &headers,
            payload,
        );
        vec![
            ("x-amz-content-sha256", payload.to_owned()),
            ("x-amz-date", date.stamp),
            ("authorization", authorization),
        ]
    }

    fn request(
        &self,
        method: &str,
        key: &str,
        payload: &str,
    ) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
        let agent = crate::proxy::agent();
        let url = self.url(key);
        let mut request = match method {
            "GET" => agent.get(url),
            "HEAD" => agent.head(url),
            _ => agent.delete(url),
        };
        for (name, value) in self.signed(method, key, payload) {
            request = request.header(name, value);
        }
        request
    }

    fn url(&self, key: &str) -> String {
        format!("https://{}{}", self.host, self.path(key))
    }

    /// Stores `body`, whose hash is `payload`, under `key`, replacing what was there.
    fn put(&self, key: &str, payload: &str, body: impl ureq::AsSendBody) -> Result<(), String> {
        let mut request = crate::proxy::agent().put(self.url(key));
        for (name, value) in self.signed("PUT", key, payload) {
            request = request.header(name, value);
        }
        request
            .header("content-type", "application/octet-stream")
            .send(body)
            .map(|_| ())
            .map_err(request_error)
    }

    /// Hands the object under `key` to `read`, at most `limit` bytes of it, or `None` when the
    /// bucket has none.
    fn get<T>(
        &self,
        key: &str,
        limit: u64,
        read: impl FnOnce(&mut dyn Read) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        match self.request("GET", key, EMPTY_SHA256).call() {
            Ok(mut response) => {
                let mut body = response.body_mut().with_config().limit(limit).reader();
                read(&mut body).map(Some)
            }
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(error) => Err(request_error(error)),
        }
    }

    /// Whether the bucket has an object under `key`.
    pub fn exists(&self, key: &str) -> Result<bool, String> {
        match self.request("HEAD", key, EMPTY_SHA256).call() {
            Ok(_) => Ok(true),
            Err(ureq::Error::StatusCode(404)) => Ok(false),
            Err(error) => Err(request_error(error)),
        }
    }

    pub fn delete(&self, key: &str) -> Result<(), String> {
        match self.request("DELETE", key, EMPTY_SHA256).call() {
            Ok(_) | Err(ureq::Error::StatusCode(404)) => Ok(()),
            Err(error) => Err(request_error(error)),
        }
    }

    /// Writes, reads back and removes a small object, which proves the credentials, the bucket
    /// and the permission to write all work. The object is removed even when reading fails.
    pub fn test(&self) -> Result<(), String> {
        let mut probe = [0u8; 16];
        getrandom::fill(&mut probe).map_err(|error| error.to_string())?;
        let key = format!("{PROBE_PREFIX}{}", hex(&probe[..8]));
        self.put(&key, &hex(&Sha256::digest(probe)), &probe[..])?;
        let read = self.get(&key, 1024, |body| {
            let mut bytes = Vec::new();
            body.read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            Ok(bytes)
        });
        let removed = self.delete(&key);
        match read? {
            Some(read) if read == probe => removed,
            Some(_) => Err("The bucket returned something else than was written".to_owned()),
            None => Err("The object written could not be read back".to_owned()),
        }
    }

    /// Encrypts the downloaded file at `plaintext` again as WhatsApp sent it and stores it. The
    /// ciphertext goes through a file in `staging`, never whole into memory, and is sent only when
    /// both hashes match the message's, so the bucket holds byte for byte what WhatsApp served.
    pub fn upload(&self, media: &Media, plaintext: &Path, staging: &Path) -> Result<(), String> {
        let temporary = staging.join(format!(".r2-{}.part", hex(&media.enc_sha256[..8])));
        let _cleanup = RemoveOnDrop(temporary.clone());
        {
            let mut encryptor = MediaEncryptor::with_key(media.media_key, media.media_type)
                .map_err(|error| error.to_string())?;
            let mut input = std::fs::File::open(plaintext).map_err(|error| error.to_string())?;
            let mut output = std::io::BufWriter::new(
                std::fs::File::create(&temporary).map_err(|error| error.to_string())?,
            );
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                let read = input.read(&mut buffer).map_err(|error| error.to_string())?;
                if read == 0 {
                    break;
                }
                encryptor
                    .update_to_writer(&buffer[..read], &mut output)
                    .map_err(|error| error.to_string())?;
            }
            let info = encryptor
                .finalize_to_writer(&mut output)
                .map_err(|error| error.to_string())?;
            output.flush().map_err(|error| error.to_string())?;
            if info.file_enc_sha256 != media.enc_sha256 || info.file_sha256 != media.sha256 {
                return Err("The file differs from what the message describes".to_owned());
            }
        }
        let file = std::fs::File::open(&temporary).map_err(|error| error.to_string())?;
        // The ciphertext's own hash is the message's encrypted hash.
        self.put(&media.object_key(), &hex(&media.enc_sha256), &file)
    }

    /// Fetches an attachment from the bucket and writes it, opened and checked against both of
    /// the message's hashes, to `writer`. `None` when the bucket does not have it. The caller
    /// discards what was written on an error.
    pub fn download<W: Write>(
        &self,
        media: &Media,
        limit: u64,
        writer: &mut W,
    ) -> Result<Option<u64>, String> {
        // Padding and the MAC make the ciphertext at most this much longer than the file.
        let ciphertext_limit = limit.saturating_add(32);
        self.get(&media.object_key(), ciphertext_limit, |body| {
            DownloadUtils::decrypt_stream_to_writer_with_hashes(
                body,
                &media.media_key,
                media.media_type,
                Some(&media.enc_sha256),
                Some(&media.sha256),
                writer,
            )
            .map_err(|error| error.to_string())
        })
    }
}

/// Removes a staging file when the upload is done with it, whichever way.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A failed request in words that never carry the signature or the secret.
fn request_error(error: ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(401 | 403) => {
            "R2 refused the credentials (check the access key and its permissions)".to_owned()
        }
        ureq::Error::StatusCode(404) => "R2 has no such bucket".to_owned(),
        ureq::Error::StatusCode(code) => format!("R2 answered HTTP {code}"),
        other => other.to_string(),
    }
}

/// An attachment as the bucket knows it: everything needed to store and open it, taken from its
/// message. Attachments without both hashes and a key are never stored.
#[derive(Clone, Copy)]
pub struct Media {
    pub media_key: [u8; 32],
    pub media_type: MediaType,
    pub enc_sha256: [u8; 32],
    pub sha256: [u8; 32],
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Media").finish_non_exhaustive()
    }
}

impl Media {
    pub fn of(downloadable: &dyn Downloadable) -> Option<Self> {
        if !downloadable.is_encrypted() {
            return None;
        }
        Some(Self {
            media_key: downloadable.media_key()?.try_into().ok()?,
            media_type: downloadable.app_info(),
            enc_sha256: downloadable.file_enc_sha256()?.try_into().ok()?,
            sha256: downloadable.file_sha256()?.try_into().ok()?,
        })
    }

    /// The key it is kept under: its ciphertext's hash, the same on every computer and for every
    /// account.
    pub fn object_key(&self) -> String {
        format!("{MEDIA_PREFIX}{}", hex(&self.enc_sha256))
    }
}

fn keyring_entry() -> Result<keyring_core::Entry, String> {
    crate::archive::app_secret_entry(KEYRING_NAME).map_err(|error| format!("{error:#}"))
}

/// The secret access key kept in the OS keyring, if one is.
pub fn load_secret() -> Result<Option<Zeroizing<String>>, String> {
    match keyring_entry()?.get_password() {
        Ok(secret) => Ok(Some(Zeroizing::new(secret))),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Keeps the secret access key in the OS keyring, or forgets it when `secret` is empty.
pub fn save_secret(secret: &str) -> Result<(), String> {
    let entry = keyring_entry()?;
    if secret.is_empty() {
        return match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(error.to_string()),
        };
    }
    entry
        .set_password(secret)
        .map_err(|error| error.to_string())
}

/// A request's time as SigV4 writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AmzDate {
    /// `20130524T000000Z`
    stamp: String,
    /// `20130524`
    day: String,
}

impl From<SystemTime> for AmzDate {
    fn from(time: SystemTime) -> Self {
        let seconds = time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        let (days, rest) = (seconds / 86_400, seconds % 86_400);
        let (year, month, day) = civil_from_days(days as i64);
        let day = format!("{year:04}{month:02}{day:02}");
        Self {
            stamp: format!(
                "{day}T{:02}{:02}{:02}Z",
                rest / 3600,
                rest % 3600 / 60,
                rest % 60
            ),
            day,
        }
    }
}

/// The calendar date `days` after 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Percent-encodes as SigV4 asks: unreserved characters stay, and `/` stays in a path.
fn uri_encode(text: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b'/' if !encode_slash => out.push('/'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Who signs, and for which region.
struct Credentials<'a> {
    access_key_id: &'a str,
    secret: &'a str,
    region: &'a str,
}

/// The `Authorization` header for a request with no query string. `headers` are the signed
/// headers, lowercase and sorted by name.
fn authorization(
    credentials: &Credentials<'_>,
    date: &AmzDate,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    payload_hash: &str,
) -> String {
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let signed_headers = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let canonical =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{}/{}/s3/aws4_request", date.day, credentials.region);
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        date.stamp,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let key = hmac(format!("AWS4{}", credentials.secret).as_bytes(), &date.day);
    let key = hmac(&key, credentials.region);
    let key = hmac(&key, "s3");
    let key = hmac(&key, "aws4_request");
    let signature = hex(&hmac(&key, &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AWS's own worked example of a signed GET (Signature Version 4, "GET Object").
    #[test]
    fn signs_as_aws_documents() {
        let date = AmzDate {
            stamp: "20130524T000000Z".into(),
            day: "20130524".into(),
        };
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let header = authorization(
            &Credentials {
                access_key_id: "AKIAIOSFODNN7EXAMPLE",
                secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                region: "us-east-1",
            },
            &date,
            "GET",
            "/test.txt",
            &[
                ("host", "examplebucket.s3.amazonaws.com".into()),
                ("range", "bytes=0-9".into()),
                ("x-amz-content-sha256", empty.into()),
                ("x-amz-date", date.stamp.clone()),
            ],
            empty,
        );
        assert_eq!(
            header,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn dates_are_written_in_utc() {
        let time = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_369_353_600);
        assert_eq!(AmzDate::from(time).stamp, "20130524T000000Z");
        let leap = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(951_825_599);
        assert_eq!(AmzDate::from(leap).stamp, "20000229T115959Z");
    }

    /// What goes to the bucket is WhatsApp's own ciphertext: it opens with the message's key and
    /// passes both hash checks, and a file that is not the message's is not sent.
    #[test]
    fn a_file_encrypts_back_to_whatsapps_blob_and_opens_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("photo.jpg");
        let plain: Vec<u8> = (0..100_000u32).map(|n| (n % 251) as u8).collect();
        std::fs::write(&path, &plain).unwrap();
        let key = [7u8; 32];
        let mut reference = Vec::new();
        let mut encryptor = MediaEncryptor::with_key(key, MediaType::Image).unwrap();
        encryptor.update(&plain, &mut reference);
        let info = encryptor.finalize(&mut reference).unwrap();
        let media = Media {
            media_key: key,
            media_type: MediaType::Image,
            enc_sha256: info.file_enc_sha256,
            sha256: info.file_sha256,
        };
        assert_eq!(
            media.object_key(),
            format!("media/{}", hex(&info.file_enc_sha256))
        );
        let mut opened = Vec::new();
        DownloadUtils::decrypt_stream_to_writer_with_hashes(
            reference.as_slice(),
            &key,
            MediaType::Image,
            Some(&media.enc_sha256),
            Some(&media.sha256),
            &mut opened,
        )
        .unwrap();
        assert_eq!(opened, plain);
        assert_eq!(
            Sha256::digest(&reference).as_slice(),
            media.enc_sha256.as_slice(),
            "the signed body hash is the message's encrypted hash"
        );
    }

    #[test]
    fn settings_need_every_field() {
        let mut settings = R2Settings {
            enabled: true,
            account_id: "abc123".into(),
            bucket: "zapfast-media".into(),
            access_key_id: "key".into(),
            local_cache_gb: 2,
        };
        assert!(Bucket::new(&settings, Zeroizing::new("secret".into())).is_ok());
        assert!(Bucket::new(&settings, Zeroizing::new(String::new())).is_err());
        settings.bucket = "Bad_Bucket".into();
        assert!(Bucket::new(&settings, Zeroizing::new("secret".into())).is_err());
        assert_eq!(
            R2Settings::default().local_limit(),
            None,
            "nothing is evicted by default"
        );
    }
}
