//! This fork's Cloudflare R2 copy of downloaded attachments.
//!
//! A download asks the bucket first and WhatsApp only when the bucket has nothing; one that came
//! from WhatsApp is copied to the bucket afterwards. With a local limit set, the attachment cache
//! keeps only the files opened most recently, and a file is removed only after the bucket has
//! answered that it holds it: the message then downloads again, from the bucket, when shown.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use super::*;
use crate::r2::{Bucket, Media, R2Settings};

/// How often the cache is measured against its limit while files keep arriving.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The bucket's state on one account's worker.
#[derive(Default)]
pub(super) struct R2State {
    pub(super) bucket: Option<Bucket>,
    /// How much of the attachment cache stays on this computer, when limited.
    limit: Option<u64>,
    /// A sweep is running on a blocking thread.
    sweeping: bool,
    /// Something reached the bucket since the last sweep.
    sweep_due: bool,
    last_sweep: Option<Instant>,
    backfilling: bool,
}

/// One attachment of the archive: where its file is and how the bucket knows it.
struct Stored {
    chat: ChatId,
    id: String,
    card: Option<usize>,
    path: PathBuf,
    media: Media,
}

/// How the bucket knows the attachment of `base` (a carousel card's picture with `card`).
pub(super) fn media_of(base: &wa::Message, card: Option<usize>) -> Option<Media> {
    if card.is_some() {
        return interactive::image_at(base, card).and_then(|image| Media::of(image));
    }
    if let Some(image) = base.image_message.as_option() {
        return Media::of(image);
    }
    if let Some(video) = base
        .video_message
        .as_option()
        .or(base.ptv_message.as_option())
    {
        return Media::of(video);
    }
    if let Some(audio) = base.audio_message.as_option() {
        return Media::of(audio);
    }
    if let Some(document) = base.document_message.as_option() {
        return Media::of(document);
    }
    sticker_of(base).and_then(|sticker| Media::of(sticker))
}

/// Fetches an attachment from the bucket into the download's place, as `fetch_attachment` does
/// from WhatsApp: staged, checked, then published. `None` when the bucket does not have it.
pub(super) async fn fetch(
    bucket: Bucket,
    media: Media,
    path: &Path,
    limit: u64,
    keep_others: bool,
    cache: &Path,
) -> Result<Option<PathBuf>, String> {
    let (target, temporary, file) = stage_attachment(path, Some(cache)).await?;
    let _staged = Staged(temporary.clone());
    let written = tokio::task::spawn_blocking(move || {
        let mut file = std::io::BufWriter::new(file);
        let written = bucket.download(&media, limit, &mut file)?;
        file.flush().map_err(|error| error.to_string())?;
        Ok::<_, String>(written)
    })
    .await
    .map_err(|error| error.to_string())??;
    if written.is_none() {
        return Ok(None);
    }
    publish_download(
        &temporary,
        &target,
        keep_others && target == path,
        Some(cache),
    )
    .await
    .map(Some)
}

impl Worker {
    /// Takes Settings' bucket. The secret is read from the keyring off the worker's thread.
    pub(super) fn set_r2(&mut self, settings: R2Settings) {
        let commands = self.commands.clone();
        tokio::task::spawn_blocking(move || {
            let bucket = Bucket::configured(&settings);
            if settings.enabled && bucket.is_none() {
                log::warn!("R2 is on but its settings or keyring secret are incomplete");
            }
            let _ = commands.send(Command::R2Ready {
                bucket,
                limit: settings.local_limit(),
            });
        });
    }

    pub(super) fn r2_ready(&mut self, bucket: Option<Bucket>, limit: Option<u64>) {
        self.r2.bucket = bucket;
        self.r2.limit = limit;
        self.r2.sweep_due = self.r2.bucket.is_some() && limit.is_some();
        self.r2_tick();
    }

    /// Copies a file just downloaded from WhatsApp to the bucket.
    pub(super) fn r2_upload_after_download(
        bucket: Bucket,
        media: Media,
        path: PathBuf,
        staging: PathBuf,
        commands: mpsc::UnboundedSender<Command>,
    ) {
        tokio::task::spawn_blocking(move || match bucket.upload(&media, &path, &staging) {
            Ok(()) => {
                let _ = commands.send(Command::R2Uploaded);
            }
            Err(error) => log::warn!("could not copy an attachment to R2: {error}"),
        });
    }

    /// Copies an attachment WhatsApp just accepted from us to the bucket. The file kept here is
    /// the very bytes that were sent, so it encrypts back to what WhatsApp holds; another account
    /// of ours receiving it then finds it in the bucket.
    pub(super) fn r2_upload_sent(&mut self, chat: &str, id: &str) {
        let Some(bucket) = self.r2.bucket.clone() else {
            return;
        };
        let Ok(Some(row)) = self.archive.message(chat, id) else {
            return;
        };
        let Some(path) = row
            .content
            .media()
            .and_then(|media| media.path.clone())
            .filter(|path| path.is_file())
        else {
            return;
        };
        let Some(media) = self
            .archive
            .raw(chat, id)
            .ok()
            .flatten()
            .and_then(|raw| wa::Message::decode_from_slice(&raw).ok())
            .and_then(|message| media_of(message.get_base_message(), None))
        else {
            return;
        };
        Self::r2_upload_after_download(
            bucket,
            media,
            path,
            self.dirs.media_cache_dir(),
            self.commands.clone(),
        );
    }

    pub(super) fn r2_uploaded(&mut self) {
        self.r2.sweep_due = true;
        self.r2_tick();
    }

    /// Runs a due sweep, at most once a minute.
    pub(super) fn r2_tick(&mut self) {
        let recent = self
            .r2
            .last_sweep
            .is_some_and(|last| last.elapsed() < SWEEP_EVERY);
        if !self.r2.sweep_due || self.r2.sweeping || recent || !self.privacy_ready {
            return;
        }
        let (Some(bucket), Some(limit)) = (self.r2.bucket.clone(), self.r2.limit) else {
            self.r2.sweep_due = false;
            return;
        };
        self.r2.sweep_due = false;
        self.r2.sweeping = true;
        self.r2.last_sweep = Some(Instant::now());
        let cache = self.dirs.media_cache_dir();
        // Only the cache shrinks: a folder the reader chose holds their own files.
        let stored: Vec<Stored> = self
            .stored_attachments()
            .into_iter()
            .filter(|stored| stored.path.starts_with(&cache))
            .collect();
        let commands = self.commands.clone();
        tokio::task::spawn_blocking(move || {
            let evicted = sweep(&bucket, stored, &cache, limit);
            let _ = commands.send(Command::R2Evicted(evicted));
        });
    }

    /// Forgets the files a sweep removed, so their messages download again when shown.
    pub(super) fn r2_evicted(&mut self, evicted: Vec<(ChatId, String, Option<usize>, PathBuf)>) {
        self.r2.sweeping = false;
        let count = evicted.len();
        for (chat, id, card, path) in evicted {
            // A newer download of the same message keeps its own path.
            let current = matches!(
                self.archive.message(&chat, &id),
                Ok(Some(row)) if row.content.place_of_file(&path) == Some(card)
            );
            if current
                && matches!(
                    self.archive.put_media_path_at(&chat, &id, card, None),
                    Ok(Some(_))
                )
            {
                self.emit_message(&chat, &id);
            }
        }
        if count > 0 {
            log::info!("removed {count} cached attachments kept in R2");
        }
    }

    /// Sends every attachment already downloaded, in the cache or the reader's folder, that the
    /// bucket does not have yet. Running it again carries on where it stopped.
    pub(super) fn r2_backfill(&mut self) {
        if self.r2.backfilling {
            return;
        }
        let Some(bucket) = self.r2.bucket.clone() else {
            self.emit(Event::R2Backfill {
                done: 0,
                total: 0,
                failed: 0,
                running: false,
            });
            return;
        };
        self.r2.backfilling = true;
        let stored = self.stored_attachments();
        let staging = self.dirs.media_cache_dir();
        let (events, waker, commands) = (
            self.events.clone(),
            self.waker.clone(),
            self.commands.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let total = stored.len();
            let (mut done, mut failed) = (0, 0);
            let report = |done, failed, running| {
                let _ = events.send(Event::R2Backfill {
                    done,
                    total,
                    failed,
                    running,
                });
                waker.wake();
            };
            report(0, 0, true);
            let _ = std::fs::create_dir_all(&staging);
            for stored in stored {
                let sent = match bucket.exists(&stored.media.object_key()) {
                    Ok(true) => Ok(()),
                    Ok(false) => bucket.upload(&stored.media, &stored.path, &staging),
                    Err(error) => Err(error),
                };
                if let Err(error) = sent {
                    log::warn!("could not copy an attachment to R2: {error}");
                    failed += 1;
                }
                done += 1;
                report(done, failed, true);
            }
            report(done, failed, false);
            let _ = commands.send(Command::R2BackfillDone);
        });
    }

    pub(super) fn r2_backfill_done(&mut self) {
        self.r2.backfilling = false;
        self.r2_uploaded();
    }

    /// Every downloaded attachment whose file is still here and whose message the bucket can
    /// store, carousel cards included.
    fn stored_attachments(&self) -> Vec<Stored> {
        let mut rows: Vec<(ChatId, String, Option<usize>, PathBuf)> = Vec::new();
        match self.archive.media_paths() {
            Ok(paths) => rows.extend(
                paths
                    .into_iter()
                    .map(|(chat, id, path)| (chat, id, None, path)),
            ),
            Err(error) => log::warn!("could not list attachments: {error}"),
        }
        match self.archive.carousel_media_paths() {
            Ok(paths) => rows.extend(
                paths
                    .into_iter()
                    .map(|(chat, id, card, path)| (chat, id, Some(card), path)),
            ),
            Err(error) => log::warn!("could not list carousel attachments: {error}"),
        }
        rows.into_iter()
            .filter(|(_, _, _, path)| path.is_file())
            .filter_map(|(chat, id, card, path)| {
                let raw = self.archive.raw(&chat, &id).ok().flatten()?;
                let message = wa::Message::decode_from_slice(&raw).ok()?;
                let media = media_of(message.get_base_message(), card)?;
                Some(Stored {
                    chat,
                    id,
                    card,
                    path,
                    media,
                })
            })
            .collect()
    }
}

/// Removes the files opened longest ago until the cache fits in `limit`, each only once the bucket
/// holds it (sending it first when it does not). Returns what was removed.
fn sweep(
    bucket: &Bucket,
    stored: Vec<Stored>,
    staging: &Path,
    limit: u64,
) -> Vec<(ChatId, String, Option<usize>, PathBuf)> {
    let mut files: Vec<(Stored, u64, SystemTime)> = stored
        .into_iter()
        .filter_map(|stored| {
            let metadata = std::fs::metadata(&stored.path).ok()?;
            let used = metadata
                .accessed()
                .or_else(|_| metadata.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            Some((stored, metadata.len(), used))
        })
        .collect();
    let mut total: u64 = files.iter().map(|(_, size, _)| size).sum();
    let mut evicted = Vec::new();
    if total <= limit {
        return evicted;
    }
    files.sort_by_key(|(_, _, used)| *used);
    for (stored, size, _) in files {
        if total <= limit {
            break;
        }
        let key = stored.media.object_key();
        let held = match bucket.exists(&key) {
            Ok(true) => true,
            Ok(false) => {
                bucket.upload(&stored.media, &stored.path, staging).is_ok()
                    && bucket.exists(&key).unwrap_or(false)
            }
            Err(error) => {
                // The bucket cannot be asked now; keep every file rather than guess.
                log::warn!("could not check R2 before freeing the cache: {error}");
                break;
            }
        };
        if held && std::fs::remove_file(&stored.path).is_ok() {
            total = total.saturating_sub(size);
            evicted.push((stored.chat, stored.id, stored.card, stored.path));
        }
    }
    evicted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(enc: Option<Vec<u8>>) -> wa::Message {
        let mut message = wa::Message::default();
        let mut image = wa::message::ImageMessage::default();
        image.media_key = Some(vec![1; 32]);
        image.file_enc_sha256 = enc;
        image.file_sha256 = Some(vec![3; 32]);
        message.image_message = MessageField::some(image);
        message
    }

    /// An attachment is kept under its ciphertext's hash, and one missing a hash is never stored.
    #[test]
    fn attachments_are_known_by_their_hashes() {
        let media = media_of(&image(Some(vec![2; 32])), None).expect("stored");
        assert_eq!(media.object_key(), format!("media/{}", "02".repeat(32)));
        assert!(media_of(&image(None), None).is_none());
        assert!(
            media_of(&image(Some(vec![2; 32])), Some(0)).is_none(),
            "a message without cards has no card picture"
        );
        assert!(media_of(&wa::Message::default(), None).is_none());
    }
}
