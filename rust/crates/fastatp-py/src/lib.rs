//! `fastatp._core`: FastATP's protocol logic, served to the Python package.
//!
//! A private module. The public Python modules (`fastatp.cid` and the rest)
//! are thin layers over it and keep their names, signatures and exceptions.
//! Rust never calls back into Python here: values come in, values or errors
//! go out.

use pyo3::prelude::*;

mod allowed;
mod authz;
mod car;
mod cid;
mod commit;
mod convert;
mod crypto;
mod dagcbor;
mod did;
mod doorman;
mod errors;
mod handle;
mod mst;
mod policy;
mod pq_tunnel;
mod resolve;
mod serve;
mod sync;
mod syntax;
mod tpm;
mod unsigned;
mod wireguard;

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<cid::PyCid>()?;
    module.add_class::<tpm::TpmKey>()?;
    module.add_function(wrap_pyfunction!(cid::base32_encode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_encode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_decode, module)?)?;
    module.add_function(wrap_pyfunction!(dagcbor::dagcbor_decode_first, module)?)?;
    module.add_function(wrap_pyfunction!(car::car_encode, module)?)?;
    module.add_function(wrap_pyfunction!(car::car_decode, module)?)?;
    module.add_function(wrap_pyfunction!(car::read_varint, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_sign, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_verify, module)?)?;
    module.add_function(wrap_pyfunction!(
        crypto::crypto_normalize_signature,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(
        crypto::crypto_deprecated_successor,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_encode_multikey, module)?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_commit_context, module)?)?;
    module.add_function(wrap_pyfunction!(
        crypto::crypto_accepted_algorithms,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(
        crypto::crypto_post_quantum_signing_algorithm,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(crypto::crypto_decode_multikey, module)?)?;
    module.add_class::<mst::MstBlocks>()?;
    module.add_function(wrap_pyfunction!(mst::mst_build, module)?)?;
    module.add_function(wrap_pyfunction!(mst::mst_build_frontier, module)?)?;
    module.add_function(wrap_pyfunction!(mst::mst_validate_key, module)?)?;
    module.add_function(wrap_pyfunction!(mst::mst_validate_record_path, module)?)?;
    module.add_function(wrap_pyfunction!(mst::mst_key_height, module)?)?;
    module.add_function(wrap_pyfunction!(mst::mst_common_prefix_len, module)?)?;
    module.add_function(wrap_pyfunction!(commit::commit_from_map, module)?)?;
    module.add_function(wrap_pyfunction!(commit::commit_from_dag_cbor, module)?)?;
    module.add_function(wrap_pyfunction!(did::continuity_rotation_key_hash, module)?)?;
    module.add_function(wrap_pyfunction!(
        did::continuity_check_rotation_key_hash,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(did::continuity_derive_slug, module)?)?;
    module.add_function(wrap_pyfunction!(did::continuity_page_payload, module)?)?;
    module.add_function(wrap_pyfunction!(did::continuity_verify, module)?)?;
    module.add_function(wrap_pyfunction!(did::continuity_prepare_append, module)?)?;
    module.add_function(wrap_pyfunction!(did::plc_require_did, module)?)?;
    module.add_function(wrap_pyfunction!(did::plc_derive_did, module)?)?;
    module.add_function(wrap_pyfunction!(did::plc_verify_audit_log, module)?)?;
    module.add_function(wrap_pyfunction!(did::plc_document_from_op, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_normalize, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_allow_tlds, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_dns_name, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_well_known_url, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_did_from_txt, module)?)?;
    module.add_function(wrap_pyfunction!(
        handle::handle_did_from_well_known,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(handle::handle_claimed_handle, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_lookup_failed, module)?)?;
    module.add_function(wrap_pyfunction!(handle::handle_check_claim, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_did_web_url, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_chain_url, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_document_status, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_chain_status, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_cache_seconds, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_did_key_document, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_firehose_url, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_firehose_at, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_twin_to_check, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::resolve_check_twin, module)?)?;
    module.add_function(wrap_pyfunction!(
        resolve::resolve_signing_key_candidates,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_size_refusal, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_refusal, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_admit, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_document_json, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_route_path, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_handle_answer, module)?)?;
    module.add_function(wrap_pyfunction!(resolve::shelf_rollback_refusal, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_constants, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_constants, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_repo_did, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_record_asked, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_list_asked, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_page, module)?)?;
    module.add_function(wrap_pyfunction!(unsigned::unsigned_record_body, module)?)?;
    module.add_function(wrap_pyfunction!(
        unsigned::unsigned_list_records_body,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(
        unsigned::unsigned_describe_repo_body,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(serve::serve_require, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_limit, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_cursor, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_refusal, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_future_cursor, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_page_after, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_blobs_since, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_list_repos_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_latest_commit_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_repo_status_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_record_asked, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_newest_asked, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_describe_server_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::serve_list_blobs_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_commit_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_sync_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_account_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_identity_body, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_outdated_cursor, module)?)?;
    module.add_function(wrap_pyfunction!(serve::frame_is_error, module)?)?;
    module.add("REFUSED_CLOSE_CODE", fastatp_core::sync::REFUSED_CLOSE_CODE)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_did, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_handle, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_at_identifier, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_nsid, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_tid, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_record_key, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_space_ref, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_uri, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_datetime, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_language, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_cid, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_at_uri, module)?)?;
    module.add_function(wrap_pyfunction!(syntax::syntax_grapheme_len, module)?)?;
    module.add(
        "WIREGUARD_OVERLAY_PREFIX",
        pyo3::types::PyBytes::new(module.py(), &fastatp_core::wireguard::OVERLAY_PREFIX),
    )?;
    module.add_function(wrap_pyfunction!(wireguard::wireguard_check_key, module)?)?;
    module.add_function(wrap_pyfunction!(
        wireguard::wireguard_overlay_address,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(wireguard::wireguard_build_uri, module)?)?;
    module.add_function(wrap_pyfunction!(wireguard::wireguard_parse_uri, module)?)?;
    module.add_function(wrap_pyfunction!(
        wireguard::wireguard_check_endpoint,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(authz::authz_is_expired, module)?)?;
    module.add_function(wrap_pyfunction!(authz::authz_rkey_minted, module)?)?;
    module.add_function(wrap_pyfunction!(authz::authz_newest_live, module)?)?;
    module.add_class::<authz::DelegationWalk>()?;
    module.add_function(wrap_pyfunction!(sync::frame_encode, module)?)?;
    module.add_function(wrap_pyfunction!(sync::frame_encode_error, module)?)?;
    module.add_function(wrap_pyfunction!(sync::frame_decode, module)?)?;
    module.add_function(wrap_pyfunction!(
        sync::sync_verify_commit_inversion,
        module
    )?)?;
    module.add_class::<allowed::Allowed>()?;
    module.add_function(wrap_pyfunction!(sync::sync_check_ops, module)?)?;
    module.add_function(wrap_pyfunction!(sync::sync_check_record, module)?)?;
    module.add_function(wrap_pyfunction!(sync::sync_check_blocks, module)?)?;
    module.add_function(wrap_pyfunction!(sync::sync_open_commit, module)?)?;
    module.add_function(wrap_pyfunction!(sync::sync_open_sync, module)?)?;
    module.add_function(wrap_pyfunction!(sync::sync_open_checkpoint, module)?)?;
    module.add_class::<sync::SyncEvent>()?;
    module.add_function(wrap_pyfunction!(doorman::challenge_message, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::knock_verify, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::knock_speaker, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::doorman_owner_claim, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::doorman_admit, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::doorman_catch_up, module)?)?;
    module.add_function(wrap_pyfunction!(doorman::proof_open, module)?)?;
    module.add_class::<doorman::RecordProof>()?;
    module.add_function(wrap_pyfunction!(policy::policy_refusals, module)?)?;
    module.add_function(wrap_pyfunction!(policy::policy_answers, module)?)?;
    module.add_function(wrap_pyfunction!(policy::policy_key_places, module)?)?;
    module.add_function(wrap_pyfunction!(policy::policy_refusal_answers, module)?)?;
    module.add_function(wrap_pyfunction!(policy::policy_follow_endings, module)?)?;
    module.add_function(wrap_pyfunction!(policy::policy_read_refusals, module)?)?;
    module.add_class::<pq_tunnel::PqTunnelHost>()?;
    module.add_class::<pq_tunnel::PqTunnelSession>()?;
    module.add_function(wrap_pyfunction!(pq_tunnel::pq_tunnel_not_spoken, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
