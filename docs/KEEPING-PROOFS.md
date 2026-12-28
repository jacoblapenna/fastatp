# Keeping a proof: what to save so a record can be checked later

FastATP answers one question about a record: did this key, which its author's
DID named when you checked, sign it? It answers when the record arrives. After
that the proof is yours to keep, and it can be checked for ever, by anyone,
with nobody asked, **as long as you also keep the DID document it was checked
under.**

People replace their keys. Afterwards the author's DID document names the new
key, and a proof you saved earlier is refused under it. Nothing in the proof
changed. The document did.

So keep two things together: the proof, and the document.

## Keep both when the record arrives

<!-- example: keeping_a_proof -->
```python
@dataclass
class Kept:
    signer: str
    proof: bytes
    document: dict[str, Any]  # plain JSON: store it wherever the proof goes

    async def check(self) -> Lexicon:
        """Check the proof under the saved document, asking no one."""
        document = DIDDocument.from_json_dict(self.document)

        async def saved(did: str) -> DIDDocument | None:
            return document if did == self.signer else None

        return await Peer(resolver=saved).verify(self.proof, expected_signer=self.signer)


async def keep(proof: bytes, signer: str, resolver) -> Kept:
    """When a record arrives: resolve its author, check it, and keep both."""
    document = await resolver(signer)
    if document is None:
        raise DIDNotFound(signer)
    kept = Kept(signer, proof, document.to_json_dict())
    await kept.check()  # raises unless the record is good now
    return kept
```

```rust
struct Kept {
    signer: String,
    proof: Vec<u8>,
    document: Value, // plain data: store it wherever the proof goes
}

/// A resolver that knows the saved document and asks no one.
impl Resolver for Kept {
    fn resolve<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, ResolveError>> {
        Box::pin(async move {
            if did == self.signer {
                Ok(self.document.clone())
            } else {
                Err(ResolveError::NoResolver(did.to_owned()))
            }
        })
    }
}

impl Kept {
    /// Check the proof under the saved document, asking no one.
    async fn check(&self) -> Result<VerifiedRecord, VerifyError> {
        proof::verify(&self.proof, self, Expect::any().signer(&self.signer)).await
    }
}

/// When a record arrives: resolve its author, check it, and keep both.
async fn keep(
    proof: Vec<u8>,
    signer: &str,
    resolver: &dyn Resolver,
) -> Result<Kept, Box<dyn std::error::Error>> {
    let document = resolver.resolve(signer).await?;
    let signer = signer.to_owned();
    let kept = Kept {
        signer,
        proof,
        document,
    };
    kept.check().await?; // an error unless the record is good now
    Ok(kept)
}
```

`keep` is where the document is judged: give it your peer's own resolver. The
default one takes a `did:key`, whose name is its key, and otherwise checks the
author's continuity chain and refuses an author with none. `check` asks no one,
so it takes the saved document as it is and looks at no chain. Trust it as far
as you trust the place you kept it.

You can't count on getting the old document later, so save it now, not when
you need it. What you need depends on the author's DID:

| Author's DID | Keep | Can somebody else trust what you kept? |
| --- | --- | --- |
| `did:key` | The proof alone. The name is the key, and it can't be replaced | Yes |
| `did:web` with a continuity chain, as FastATP makes them | The proof, the document and the chain | Yes, when the DID ends in its hash: the chain holds every document that identity has had, each new one signed for. For a plain domain name, only while the domain still names that chain |
| Any other `did:web` | The proof and the document | Only on your word. Nothing shows that the domain ever served that document |
| `did:plc` | The proof and the document | Yes, while its directory can be asked. The directory's signed history of the identity shows it, not the document you saved |

A default peer reads only the first two. The others are refused unless you
[choose otherwise](TOPOLOGIES.md#strict-by-default-which-identities-a-peer-talks-to).

## What a check under a saved document says

It says the record was signed by a key that document named. It does not say:

- **That the key still counts.** Only the document served today says that.
- **When it was signed.** The dates in a record are its author's word.
- **That the author signed it, once the key has been replaced.** Keys are
  replaced because they were lost, because it was time, or because they were
  stolen. A thief with the old key can still sign with it, and put any date
  on it.

What you do have is your own knowledge that the record was good when you
checked it. If others will need that, write it down as a record of your own:
what you received, by its address and CID, and when. Then they have your
signed word for it. How long to keep things, what to call a record whose
author's key has changed, and whose word to take are your app's to decide.
FastATP has no call for them.

## If the author still has the record

You may not need the old proof. When a key is replaced through FastATP, the
newest commit is signed again with the new key, and that covers every record
still in the repo. Ask for a new proof and it checks under today's document.
A saved proof is for the record that has since been changed or deleted, or
whose author is gone.

[Getting started, part 3: a new pen](../tutorials/ROTATION.md) shows all of this happening
between two machines: a saved proof refused after the key changes, and a new
one accepted.
