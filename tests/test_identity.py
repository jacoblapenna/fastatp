async def test_a_served_identity_announces_its_rotation(tmp_path):
    """The server an identity made hears of a rotation: the re-signed head
    goes out on its firehose as a #sync, with nothing written after it."""
    from fastatp import Identity, crypto

    identity = await Identity.bootstrap(domain="alice.example", state_dir=tmp_path)
    server = identity.create_server()
    sent: list[object] = []

    async def emit_sync() -> None:
        sent.append(identity.repo.commit_cid)

    server._primary.emit_sync = emit_sync  # type: ignore[method-assign]
    cold = identity.rotation_private_key
    assert cold is not None
    following = crypto.generate_key(crypto.ROTATION_ALGORITHM)
    pen = crypto.generate_keypair()
    await identity.rotate(
        pen, cold, next_rotation_keys=[crypto.encode_did_key(following.public_key())]
    )
    assert sent == [identity.repo.commit_cid]  # the re-signed head, announced
    assert server.repo.commit.verify(pen.public_key())
