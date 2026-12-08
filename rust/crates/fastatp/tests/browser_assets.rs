//! A host serves the browser peer bundle as it was built, and only one
//! built from this crate's release.

use std::path::Path;

use fastatp::server::{AssetsError, BrowserAssets, Method, Request};

/// The crate's release the way a bundle is stamped with it.
fn stamped() -> String {
    env!("CARGO_PKG_VERSION")
        .replace("-dev.", ".dev")
        .replace("-rc.", "rc")
}

fn bundle(directory: &Path, version: &str) {
    std::fs::create_dir_all(directory.join("snippets")).unwrap();
    std::fs::write(
        directory.join("fastatp_wasm_bg.wasm"),
        b"\x00asm\x01\x00\x00\x00",
    )
    .unwrap();
    std::fs::write(directory.join("fastatp_wasm.js"), "export default {};\n").unwrap();
    std::fs::write(directory.join("fastatp_wasm.d.ts"), "export {};\n").unwrap();
    std::fs::write(directory.join("snippets/glue.js"), "// glue\n").unwrap();
    std::fs::write(directory.join("VERSION"), format!("{version}\n")).unwrap();
}

#[test]
fn the_bundle_is_served_with_the_types_and_caching_a_browser_needs() {
    let directory = tempfile::tempdir().unwrap();
    bundle(directory.path(), &stamped());
    let assets = BrowserAssets::load(directory.path()).unwrap();

    let wasm = assets.handle(&Request::get("/fastatp_wasm_bg.wasm"));
    assert_eq!(wasm.status, 200);
    assert_eq!(wasm.header("content-type"), Some("application/wasm"));
    assert_eq!(wasm.header("cache-control"), Some("max-age=3600"));
    assert!(wasm.body.starts_with(b"\x00asm"));

    let js = assets.handle(&Request::get("/fastatp_wasm.js"));
    assert_eq!(js.header("content-type"), Some("text/javascript"));
    let stubs = assets.handle(&Request::get("/fastatp_wasm.d.ts"));
    assert_eq!(stubs.header("content-type"), Some("text/plain"));
    // the snippets the loader imports sit in a folder of their own
    let nested = assets.handle(&Request::get("/snippets/glue.js"));
    assert_eq!(nested.status, 200);
    assert_eq!(nested.body, b"// glue\n");
}

#[test]
fn the_manifest_lists_the_bundle_and_is_never_cached() {
    let directory = tempfile::tempdir().unwrap();
    bundle(directory.path(), &stamped());
    let assets = BrowserAssets::load(directory.path()).unwrap();
    assert_eq!(assets.version(), stamped());

    let manifest = assets.handle(&Request::get("/"));
    assert_eq!(manifest.status, 200);
    assert_eq!(manifest.header("cache-control"), Some("no-store"));
    let body: serde_json::Value = serde_json::from_slice(&manifest.body).unwrap();
    assert_eq!(body["version"], stamped());
    let files: Vec<&str> = body["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file.as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        [
            "fastatp_wasm.d.ts",
            "fastatp_wasm.js",
            "fastatp_wasm_bg.wasm",
            "snippets/glue.js"
        ]
    );
}

#[test]
fn nothing_but_the_bundle_is_served() {
    let outer = tempfile::tempdir().unwrap();
    let directory = outer.path().join("static");
    bundle(&directory, &stamped());
    std::fs::write(outer.path().join("outside.txt"), "never served").unwrap();
    // a link out of the bundle is not part of it
    #[cfg(unix)]
    std::os::unix::fs::symlink(outer.path().join("outside.txt"), directory.join("link.txt"))
        .unwrap();
    let assets = BrowserAssets::load(&directory).unwrap();

    for path in [
        "/../outside.txt",
        "/snippets/../../outside.txt",
        "/link.txt",
        "/nope.wasm",
        // a folder is not a file, and the stamp is not served
        "/snippets",
        "/snippets/",
        "/VERSION",
        "//fastatp_wasm.js",
    ] {
        assert_eq!(assets.handle(&Request::get(path)).status, 404, "{path}");
    }
    let posted = Request::new(Method::Post, "/fastatp_wasm.js");
    assert_eq!(assets.handle(&posted).status, 405);
}

#[test]
fn a_directory_with_no_bundle_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let never_built = directory.path().join("never-built");
    assert!(matches!(
        BrowserAssets::load(&never_built),
        Err(AssetsError::NotBuilt(at)) if at == never_built
    ));
    // a stamp that is there and cannot be read is not called a missing build
    std::fs::create_dir(directory.path().join("VERSION")).unwrap();
    assert!(matches!(
        BrowserAssets::load(directory.path()),
        Err(AssetsError::Io(_))
    ));
    std::fs::remove_dir(directory.path().join("VERSION")).unwrap();
    // files with no stamp are not a bundle either
    std::fs::write(directory.path().join("fastatp_wasm.js"), "x").unwrap();
    assert!(matches!(
        BrowserAssets::load(directory.path()),
        Err(AssetsError::NotBuilt(_))
    ));
}

#[test]
fn a_bundle_from_another_release_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    bundle(directory.path(), "0.0.999.dev1");
    let refused = BrowserAssets::load(directory.path()).unwrap_err();
    assert!(matches!(
        &refused,
        AssetsError::VersionDrift { bundled, expected }
            if bundled == "0.0.999.dev1" && expected == env!("CARGO_PKG_VERSION")
    ));
    // a bundle stamped in Cargo's own spelling is this release too
    bundle(directory.path(), env!("CARGO_PKG_VERSION"));
    assert!(BrowserAssets::load(directory.path()).is_ok());
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn the_bundle_nests_in_an_application() {
    let directory = tempfile::tempdir().unwrap();
    bundle(directory.path(), &stamped());
    let assets = BrowserAssets::load(directory.path()).unwrap();
    let app = axum::Router::new().nest_service("/fastatp", assets.router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let get = |path: &'static str| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        String::from_utf8_lossy(&answer).to_lowercase()
    };
    let wasm = get("/fastatp/fastatp_wasm_bg.wasm").await;
    assert!(wasm.starts_with("http/1.1 200"), "{wasm}");
    assert!(wasm.contains("content-type: application/wasm"), "{wasm}");
    // the manifest is at the mount, with or without the closing slash
    for mount in ["/fastatp", "/fastatp/"] {
        let manifest = get(mount).await;
        assert!(manifest.starts_with("http/1.1 200"), "{manifest}");
        assert!(manifest.contains("\"files\""), "{manifest}");
    }
    let escaped = get("/fastatp/..%2Foutside.txt").await;
    assert!(escaped.starts_with("http/1.1 404"), "{escaped}");
}
