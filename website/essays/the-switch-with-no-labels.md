# The switch with no labels: basements, lasers, and information theory

By Jacob Lapenna, 7 December 2026.

You're standing at the top of the basement stairs. The door is locked, you
don't have the key, and you want to know whether somebody left the light on
down there. There's a switch on the wall next to you, and a second one at the
bottom of the stairs, on the other side of the door. You know the wiring. It's
a standard
["three-way" switch](https://en.wikipedia.org/wiki/Multiway_switching). The light is on
whenever the two switches disagree.

Your switch is up. Is the light on?

You can't know. Up might be on or it might be off, depending on how somebody
left the other one. You can flip yours, and the light will certainly change,
from something you don't know to something else you don't know.

I was doing some home electrical work recently when I noticed that three-way
switches don't even have ON and OFF printed on the toggle. An ordinary toggle
does. A three-way can't, because the label wouldn't be true. The manufacturer
has the same problem you do at the top of the stairs. If you can't see the
light, you have to know both switch positions before you can know whether it's
on.

Then somebody in the basement shouts, "Mine's down!" The door is still closed
and locked, but now you know.

## Zero plus zero is one

Say each switch is up or down with even odds, and neither one knows about the
other. Call the top one `T`, the bottom one `B`, and the light `L`. The light
is the [exclusive or](https://en.wikipedia.org/wiki/Exclusive_or) of the two,
and [mutual information](https://en.wikipedia.org/wiki/Mutual_information),
`I`, measures how much knowing one thing tells you about another:

```text
L = T ⊕ B

I(L; T)    = 0 bits
I(L; B)    = 0 bits
I(L; T, B) = 1 bit
```

Zero plus zero is one. The bit isn't in the top switch, and it isn't in the
bottom switch. It only exists where the two meet. Information theorists call
this [synergy](https://arxiv.org/abs/1004.2515). And the
[data processing inequality](https://en.wikipedia.org/wiki/Data_processing_inequality) says no
amount of intelligence gets around it. If `Y` is anything you work out from
the top switch alone, then:

```text
I(L; Y) ≤ I(L; T) = 0
```

`Y` can be a hunch, a month of staring, or the output of the largest model
ever trained. At the top of the stairs, that model is right half the time, and
so is a coin flip.

It doesn't get better with more switches. Wire a hundred to the one bulb, tell
me ninety-nine of them, and every guess there could ever be is still right
exactly half the time. Not at most half. Exactly. Ninety-nine switches out of
a hundred are worth the same as none.

The basement is the extreme case, and I picked it on purpose. Real data is
messier, and one switch usually tells you a little something. But whatever
part of the answer lives only in the combination, nobody holding one piece can
reach it. If you'd rather not take my word for it, here's
[the proof in Lean](../explainers/no-labels.md), a language where a proof that
compiles is a proof that's right. The page reads each claim out in plain
words, in this essay's order.

## Invisible light in, green light out

In graduate school I worked on
[nonlinear optics](https://en.wikipedia.org/wiki/Nonlinear_optics). Linear means you can
take the inputs one at a time and add up the answers. Cross two flashlight
beams and they pass through each other like nothing happened. But send intense
enough light into the right crystal, and the crystal responds to the square of
their sum. And squaring a sum gives something extra:

```text
(A + B)² = A² + B² + 2AB
```

That last term belongs to neither beam. It's another color of light entirely,
from the crystal's nonlinear response. It's how you get colors out that never
went in. A related trick is inside many green laser pointers. Infrared light
you can't see goes into a crystal, and green light you can see comes out.

Now call a switch +1 when it's up and −1 when it's down, and the light +1 when
it's on:

```text
L = −T × B
```

The basement light is nothing but a product too. I think that's what I
recognized in [atproto](https://atproto.com), the protocol under Bluesky,
before I could say why. How easy it makes handling information and
orchestrating work. On atproto, everything you say is a signed record in your
own repo, and anyone can follow that repo's stream of changes, its firehose. A
single peer's firehose is a beam of information. A peer following two beams is
the crystal. When it couples what it hears from each, it can do things neither
beam can alone. This is a very simple idea. Concentrate information to gain
insights from the aggregate. But something about atproto for machines just
felt immediately powerful to me, and so I created [FastATP](../pages/index.md)
to explore it. It's a library, for Python and Rust, that makes any program a
peer. It signs records into its own repo with a key that never leaves it, and
follows the repos of others, in public or over a private network.

## Every foot costs money

I'm the technical founder of [WellSmart Technologies](https://wellsmart.com/),
where we bring intelligence and turnkey telemetry to groundwater wells. The
basement I actually think about is an aquifer, and nobody has a key to this
basement.

Pump a well, and the water level around it drops in a
[cone of depression](https://en.wikipedia.org/wiki/Cone_of_depression). Run two wells
near each other and the cones overlap underground. This is well interference.
Each well drawing down the water in the other. And we care because it costs
money to lift things. The lower the water drops, the more it costs to lift the
next gallon, and each pump is digging the other one's hole deeper.

It's a friendlier basement. We can measure plenty from a single well, and we
know if either pump is off, there's no interference. But when both are
running, a well's own gauge can't say how much of its drawdown is the
neighbor's doing. For that it needs the other well's flow.

To a good approximation, drawdowns
[superpose](https://en.wikipedia.org/wiki/Superposition_principle). The drop
at any one well is its own plus a little from each of the others. That part is
linear. But the power consumed goes like flow times lift, and the lift already
has everybody's flow in it. For two matched wells pumping `Q₁` and `Q₂`, where
`h` is the lift at rest, `a` is how far a well draws itself down per unit of
flow, and `b` is how far it draws down the other:

```text
lift₁ = h + aQ₁ + bQ₂
lift₂ = h + aQ₂ + bQ₁

power ∝ Q₁·lift₁ + Q₂·lift₂
      = h(Q₁ + Q₂) + a(Q₁² + Q₂²) + 2bQ₁Q₂
```

There it is again, the same cross term as the crystal. The drawdowns add, and
the bill multiplies. That last term belongs to the pair.

Measuring the bill isn't the hard part. Put a power meter on every pump and
add them up, or measure every water level and work it out, and the cross term
is in the total, because each well's lift already has drawdown from its
neighbors in it. But the total doesn't say how to get the same water for less.
For that you need to know how the bill moves when one pump speeds up and
another slows down. That is the cross term by itself, and no well's meter can
pull it apart from the rest. Twenty wells have 190 pairs.

You can't learn it one well at a time, either. The coupling, or how hard well
2 pushes on well 1, has to be learned from history, and well 1's own history
can't tell a strong neighbor pumping a little from a weak neighbor pumping a
lot. Halve the coupling, double the neighbor's flow, and well 1 sees exactly
the same thing, forever. To learn it, you have to put well 1's water level
beside well 2's flow, the same minute, in one place.

And the field won't find the cheaper split by itself. Each pump answers to its
own lift, and never feels what it's doing to the others.

So you can't say what interference is costing you, find the cheaper split, or
even learn the field without every well's numbers, from the same minute, in
one place. And before you move water on those numbers, you want
authentication. You want to know it was the wells that measured the numbers
you're using and no one else.

Wells are just the case I know. Anywhere the answer lives between sources,
it's the same job, and the hard part was never the math. It's getting every
source into the same place at the same minute, privately, signed by whoever
said it, and keeping it there. And preferably doing all this without
provisioning long-lived shared secrets across your measurement fleet.

## Couldn't you just...

The math doesn't care how the numbers get there. A signed record, a tool call,
a database row, or a good pair of lungs all count. So the question isn't
whether MCP or a database can do this. They can. It's how much I have to
build, and keep running, to get every well into one place, every minute, for
years, without shared secrets crossing the wire.

Here's the FastATP version. Each well commits its flow and its lift once a
minute, to its own repo, at the edge. A small peer in the cloud follows them
all:

```python
flow = {}


@app.on(WellState)
async def check(well, ctx):
    flow[ctx.issuer_did] = well.gpm
    running = sorted(did for did, gpm in flow.items() if gpm > 0)
    if len(running) > 1:
        notice = Interference(wells=running)
        await app.emit(Interference.nsid, generate_tid(), notice)
```

No agent, no model, no polling, no token. If wells overlap, my peer writes a
signed notice in its own repo. To add a well, I follow one more.

Now the same field on [MCP](https://modelcontextprotocol.io). Every piece of
it works. The question is what I build and maintain to get there.

- **The meeting place is mine to build.** MCP puts composition in the host, on
  purpose: the
  [spec](https://modelcontextprotocol.io/specification/2026-07-28/architecture)
  keeps servers from seeing into each other, and the host decides what crosses
  between them. So I run a server with a `well_state` tool at every well, and
  I write and run a host that holds a session to each one, notices when one
  drops, reconnects, and either asks often enough not to miss an overlap or
  subscribes and stays awake. With FastATP, the meeting place is a follow.
- **The history is mine to build.** A tool call answers with how things are
  now. Learning how hard each well pushes on the others needs months of every
  well, minute by minute, with no holes where the host was down. So beside the
  host I'd stand up a database, with a schema to migrate and a backfill for
  the minutes I missed. A FastATP repo already is the well's history. A
  follower that was down reads what it missed.
- **The proof of who said what is mine to build.** When a peer moves water on
  the word of twenty wells, I want to know it was the wells talking. A tool
  result carries no signature from the well, so I'd add signing to every
  server and checking to the host. That's rebuilding signed records by hand.
  In FastATP, every record is signed by the well that made it.
- **Anyone else who wants it is mine to serve.** The customer's dashboard, the
  billing run, and the neighbor whose well shares the aquifer. Each wants the
  same readings or the same notices. On MCP, each one either connects to every
  well server too, or I put an API on my host and run that as well. On FastATP
  they follow the wells, or my peer's notices, and I build nothing.
- **The logins are mine to hand out.** I could put every MCP server on a
  private network and skip logins. Then reach is the only gate, and anyone who
  can reach a well can call every tool on it. A tool call runs code at the
  well. So the day the dashboard should only read and the optimizer alone
  should move a pump, every caller needs its own permission, and MCP's answer
  is
  [OAuth](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
  A bearer token sent with every request, good for whoever holds it. That's a
  shared secret to issue, store, rotate and revoke, per caller, per well.
  Reading a FastATP repo runs nothing at the well. It's a GET of signed data
  that the reader checks for itself. If these readings weren't proprietary, I
  could serve them to the open internet with no tunnel at all, and still not
  share a secret. Open a tool the same way and strangers are running my code
  at the well. And who may read a private repo is a declarative signed record
  too. Delete the record and they're out.

Send every well to a database in the cloud instead? Also yes. A `JOIN` is a
cross term, and I don't think it's different at all, mathematically. For one
owner's wells it's a perfectly good answer. But it's a pipeline to build, a
schema to migrate, credentials to rotate and a backend to keep alive, all
before the first two wells can meet. And unless you go out of your way, the
cryptographic proof of which well said what doesn't survive the trip.

None of this is impossible on MCP or a database. It's more to build, and more
to keep alive. FastATP has wiring too. You choose who to follow, and a private
peer has to admit you. Follow ten peers out of a hundred and you'll directly
see fewer than 1% of the pairs, same as a host with ten servers. It's also
much younger than either alternative, and if you want one model using local
tools in one session,
[MCP is simpler](../../README.md#when-mcp-or-a2a-is-the-better-choice).

What you don't have to build is the place where things meet. That plumbing is
already in the walls. To publish, you commit. To combine, you follow. To let
others build on what you found, you commit again. And every piece is signed by
whoever said it.

## Not even I know that signing pen

That last part matters most when the answer moves water. The way I'm building
it, each well's signing key is born inside a
[TPM](https://en.wikipedia.org/wiki/Trusted_Platform_Module) at the well site
and never leaves. Nobody types it, copies it or backs it up. Not even I know
that pen. No secret crosses the wire, because there's none to send.

A signature proves which well said it. It doesn't prove the sensor was right.
So sensor status and health go in the repo too, signed beside the readings
they explain. And when my peer moves some flow, its record cites the hashes of
the readings it used. Keep the records and the key history, and every decision
carries its own chain of custody. Which wells said what, that minute, and how
healthy their sensors claimed to be, cryptographically checkable offline by
anyone with the signed records and the public keys.

For how long? [Three days ago](the-key-nobody-has-seen.md) I wrote that I was
waiting on atproto to move commit signing to post-quantum. That's still true
for anything atproto reads, and it's still FastATP's default, because that's
where the people are. But atproto will never get a chance to read a well
field. Those repos are open to every peer on a private tailnet and invisible
to everyone else. So FastATP now lets
[the builder choose](../../docs/decisions/0009-the-builder-chooses-the-record-signing-algorithm.md),
and a private network can sign every record with
[ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final) without waiting for
anybody.

The tunnel isn't waiting, either. As of last week,
[Tailscale 1.106](https://tailscale.com/changelog#2026-12-02-client) adds
[ML-KEM-768](https://csrc.nist.gov/pubs/fips/203/final) to the WireGuard
handshake whenever both ends are up to date. It's a hybrid, so somebody
recording the traffic today, hoping for a quantum computer later, would have
to break both the new math and the old math. The tunnel keeps the readings
private, and the signature says who made them.

The holdout is the TPM. Putting a post-quantum pen inside one has to wait for
chips that speak it. For now, you pick either a pen nobody can take, or a pen
a quantum computer can't forge.

I'd take the pen nobody can take, because of what's around it. The pen just
signs. To forge its signature, a quantum computer first needs the well's
public key, and the way I'm building it, that key and everything it signed
never leave the tailnet. The tunnel is post-quantum already, so recording the
traffic doesn't get it either. And somebody who got that far anyway could sign
as the well, but couldn't become it. Naming a well's next pen takes its
rotation key, which is ML-DSA-87, kept cold, and hidden behind a hash until
the day it's used. So I rotate, and the forger is holding a key the well no
longer answers to. When the chips catch up, moving the pen to post-quantum is
one more rotation.

## The light is on

Nobody had to hand over a key to the basement. Somebody downstairs said one
true thing, you put it together with yours, and anyone else who follows you
both can do the same, including an agent neither of you thought to prompt.

Your switch is up. Theirs is down. The door is still locked, and the light is
on.

I built FastATP so that finding what lives between coupled sources of
information is easy to build and easy to keep running, at scale.
