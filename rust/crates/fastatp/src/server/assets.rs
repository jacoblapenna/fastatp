//! The browser peer's files, served as built.
//!
//! The browser peer is `fastatp-wasm` compiled to a bundle: a `.wasm`
//! file, the JavaScript that loads it, and a `VERSION` file naming the
//! release it was built from (`scripts/build-wasm.sh` makes one, and the
//! Python wheel ships one). [`BrowserAssets`] serves such a bundle from a
//! directory you name: this crate carries no bundle of its own.
//!
//! A bundle is served only in lockstep with this crate. One built from
//! another release would run a different peer in the browser than the
//! host it talks to expects, so [`BrowserAssets::load`] refuses it rather
//! than serve it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;

use super::{Method, Request, Response};

/// The file in a bundle that names the release it was built from.
const VERSION_FILE: &str = "VERSION";
/// How long a browser may keep a file of the bundle.
const CACHE_CONTROL: &str = "max-age=3600";

/// Why a bundle is not served.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AssetsError {
    /// There is no bundle in the directory: it holds no `VERSION` file.
    #[error("no browser peer bundle at {}: build one with scripts/build-wasm.sh", .0.display())]
    NotBuilt(PathBuf),
    /// The bundle was built from another release than this crate.
    #[error("the browser peer bundle is version {bundled} but fastatp is {expected}")]
    VersionDrift {
        /// The release the bundle names.
        bundled: String,
        /// This crate's release.
        expected: String,
    },
    /// A file of the bundle could not be read.
    #[error("the browser peer bundle could not be read: {0}")]
    Io(#[from] std::io::Error),
}

/// One file of the bundle.
struct Asset {
    media_type: &'static str,
    bytes: Vec<u8>,
}

/// A browser peer bundle, read once and served from memory.
///
/// ```no_run
/// use fastatp::server::{BrowserAssets, Request};
///
/// let assets = BrowserAssets::load("fastatp/browser/static")?;
/// let manifest = assets.handle(&Request::get("/"));
/// assert_eq!(manifest.status, 200);
/// # Ok::<(), fastatp::server::AssetsError>(())
/// ```
///
/// With the `axum` feature, `router()` is an `axum::Router` to mount where
/// the page expects the bundle:
/// `app.nest_service("/fastatp", assets.router())`.
#[derive(Clone)]
pub struct BrowserAssets {
    version: Arc<str>,
    files: Arc<BTreeMap<String, Asset>>,
}

impl std::fmt::Debug for BrowserAssets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserAssets")
            .field("version", &self.version)
            .field("files", &self.files.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl BrowserAssets {
    /// Read the bundle in `directory`.
    ///
    /// Every file is read here, once, so a request never touches the disk
    /// and no path a caller sends is ever joined to one. A link is not
    /// followed: only files that are in the directory are served.
    ///
    /// # Errors
    ///
    /// [`AssetsError::NotBuilt`] when the directory holds no bundle,
    /// [`AssetsError::VersionDrift`] when the bundle was built from another
    /// release than this crate, and [`AssetsError::Io`] when a file cannot
    /// be read.
    pub fn load(directory: impl AsRef<Path>) -> Result<Self, AssetsError> {
        let directory = directory.as_ref();
        let stamped = match std::fs::read_to_string(directory.join(VERSION_FILE)) {
            Ok(stamped) => stamped,
            // no stamp is no bundle; a stamp that cannot be read is a
            // fault of its own, and is not called a missing build
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error.into()),
        };
        let bundled = stamped.trim();
        if bundled.is_empty() {
            return Err(AssetsError::NotBuilt(directory.to_owned()));
        }
        let expected = env!("CARGO_PKG_VERSION");
        if cargo_spelling(bundled) != expected {
            return Err(AssetsError::VersionDrift {
                bundled: bundled.to_owned(),
                expected: expected.to_owned(),
            });
        }
        let mut files = BTreeMap::new();
        read_into(&mut files, directory, "")?;
        files.remove(VERSION_FILE);
        Ok(BrowserAssets {
            version: bundled.into(),
            files: Arc::new(files),
        })
    }

    /// The release the bundle names, as its `VERSION` file spells it.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The files served, by the path each is served at.
    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// Answer a request: `/` with the manifest (`{"version", "files"}`),
    /// a file's path with the file, anything else with 404.
    pub fn handle(&self, request: &Request) -> Response {
        if request.method != Method::Get {
            return Response::error(405, "MethodNotAllowed", "the bundle is read with GET");
        }
        let path = request.path.strip_prefix('/').unwrap_or(&request.path);
        if path.is_empty() {
            let manifest = serde_json::json!({
                "version": &*self.version,
                "files": self.files().collect::<Vec<_>>(),
            });
            return Response::json(200, &manifest).with_header("cache-control", "no-store");
        }
        match self.files.get(path) {
            Some(asset) => Response::new(200)
                .with_header("content-type", asset.media_type)
                .with_header("cache-control", CACHE_CONTROL)
                .with_body(asset.bytes.clone()),
            None => Response::json(404, &serde_json::json!({"error": "not_found"})),
        }
    }
}

#[cfg(feature = "axum")]
impl BrowserAssets {
    /// The bundle as an `axum::Router`: mount it where the page looks for
    /// the browser peer. Every path goes to [`handle`](BrowserAssets::handle).
    ///
    /// Mount it with `nest_service`, which gives it the mount's own path
    /// with and without a closing slash. `nest` leaves the path with the
    /// slash to the application around it, so the manifest would be
    /// missing there.
    pub fn router(self) -> axum::Router {
        axum::Router::new().fallback(move |incoming: axum::extract::Request| {
            let method = match *incoming.method() {
                axum::http::Method::GET => Method::Get,
                axum::http::Method::POST => Method::Post,
                _ => Method::Other,
            };
            let request = super::carry::head(method, incoming.uri(), incoming.extensions());
            let answer = super::carry::response(self.handle(&request));
            async move { answer }
        })
    }
}

/// Read every file under `directory` into `files`, named by its path from
/// the bundle's root with `/` between the parts.
fn read_into(
    files: &mut BTreeMap<String, Asset>,
    directory: &Path,
    prefix: &str,
) -> Result<(), AssetsError> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        // a name that is not text has no path to be served at
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let served_at = format!("{prefix}{name}");
        // the entry's own type: a link is neither a file nor a directory
        let kind = entry.file_type()?;
        if kind.is_dir() {
            read_into(files, &entry.path(), &format!("{served_at}/"))?;
        } else if kind.is_file() {
            let asset = Asset {
                media_type: media_type(&name),
                bytes: std::fs::read(entry.path())?,
            };
            files.insert(served_at, asset);
        }
    }
    Ok(())
}

/// What a browser is told a file is. A `.wasm` file must be named as one
/// for the browser to compile it as it arrives.
fn media_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, extension)| extension) {
        Some("wasm") => "application/wasm",
        Some("js" | "mjs") => "text/javascript",
        Some("json" | "map") => "application/json",
        // the type stubs (`.d.ts`) beside the JavaScript
        Some("ts") => "text/plain",
        _ => "application/octet-stream",
    }
}

/// A release as Cargo spells it. The bundle is stamped the way the Python
/// package spells a release (`0.4.1.dev0`, `0.4.1rc1`); this crate's is
/// spelled `0.4.1-dev.0`, `0.4.1-rc.1`.
fn cargo_spelling(version: &str) -> String {
    for (python, cargo) in [(".dev", "-dev."), ("rc", "-rc.")] {
        let Some((release, number)) = version.rsplit_once(python) else {
            continue;
        };
        let counted = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
        if counted && !release.contains('-') {
            return format!("{release}{cargo}{number}");
        }
    }
    version.to_owned()
}

#[cfg(test)]
mod tests {
    use super::cargo_spelling;

    #[test]
    fn a_release_is_compared_in_cargo_spelling() {
        assert_eq!(cargo_spelling("0.4.6"), "0.4.6");
        assert_eq!(cargo_spelling("0.4.6.dev0"), "0.4.6-dev.0");
        assert_eq!(cargo_spelling("0.4.6rc12"), "0.4.6-rc.12");
        // already Cargo's spelling, or nothing this knows: left as it is
        assert_eq!(cargo_spelling("0.4.6-dev.0"), "0.4.6-dev.0");
        assert_eq!(cargo_spelling("0.4.6-rc.1"), "0.4.6-rc.1");
        assert_eq!(cargo_spelling("0.4.6.devx"), "0.4.6.devx");
    }
}
