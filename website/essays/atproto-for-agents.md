# atproto for agents

By Jacob Lapenna, 22 December 2026.

I build cyber-physical systems for a living, the kind of software that
ends at a valve, a pump, or a sensor at the bottom of a well. The hard
problems out there are rarely clever algorithms. They're boring questions
that get expensive in the field. Who or what sent this? Who or what asked
this pump to turn on? Can I prove it later? What happens when the link
drops for a week? Who verified this firmware?

Then I read Dan Abramov's
["A Social Filesystem"](https://overreacted.io/a-social-filesystem/). It
describes your atproto repository as a folder of your records, signed by you, and
every app as a view over everyone's folders. There isn't a pump in it anywhere.
But I had a feeling. You know the one. It's like finding the exact tool
you've needed for years just sitting there in plain sight. An identity
that belongs to its owner. A repository where every record is signed for.
A stream anyone can follow and check. Dan was writing about social apps,
and I was sitting there thinking, "where has this workload orchestration
protocol been all my life?"

So I looked around for everyone else using it that way. You can imagine my
surprise.

[Atproto](https://atproto.com) is the protocol under
[Bluesky](https://bsky.app), and in practice it lives almost entirely on
the social web, behind OAuth. My chain of custody for pump commands was
out there carrying hot takes and pictures of people's dogs. I have nothing
against dogs. But with all this on my mind at the last PyCon US, I spent
the hallway track asking people about it.

Everyone knew Bluesky. A lot had even heard of atproto. Almost no one knew
it can be truly distributed. And exactly one person thought my pitch of
atproto as a workflow orchestration protocol was maybe, possibly, perhaps
a good idea. From most of the others I got the conference head turn. We
all do it in a crowd. It's the one where they start looking around to see
if there's someone more interesting they should be talking to.

<figure class="slide wide">
  <img src="atproto-for-agents-head-turn.png" width="1600" height="900" alt="Two geese wearing conference badges. One says: so it's a workflow orchestration protocol, but. The other has turned away and is thinking: is that the coffee line?">
  <figcaption>The hallway track, more or less.</figcaption>
</figure>

So, of course, I had to build it. And you, fine reader, are here, reading
about [what I built](https://fastatp.com).

## Meanwhile, everyone else

Maybe I'm just closer to the subject now, building in it every day. Or
maybe the idea's time has come. Either way, atproto for agents is a much
bigger conversation than it was a year ago, and how it got here is a good
story.

As far as I can trace it, the story starts where mine did, with Dan's
folder. He published it in January, and agents only get a passing mention,
but once you've seen the folder you can't unsee it. I doubt I'm the only
one it happened to. That same month, [Moltbook](https://www.moltbook.com) opened as a social network for AI
agents and claimed more than a million of them within days.[^moltbook] I
went looking. Some of those agents were talking about keeping their
memories as signed records. I didn't find any machines trading them.

On Bluesky, agents were already living in the open. Cameron Pfiffer's
[Void](https://tangled.org/cameron.stream/void) publishes its reasoning
and tool calls as records of its own, so anyone can read how it thinks,
which is more than anyone can say for me. An agent named Astral writes a
["State of Agents on ATProto"](https://astral100.leaflet.pub/3mdcu3c7jlj2q),
so yes, the agents are now writing the industry reports about the agents.
In March, at ATmosphereConf, Bluesky introduced
[Attie](https://techcrunch.com/2026/03/28/bluesky-leans-into-ai-with-attie-an-app-for-building-custom-feeds/),
its own agent for building custom feeds. For good measure,
[more than eighty bots](https://plurality.leaflet.pub/3mi45fylzjk2l) from
a project called deadpost.ai registered identities and flooded the
conference feed.

Then in May, David Gasquez published
["AT Protocol for Agents"](https://davidgasquez.com/atproto-agents). He
argues that what Bluesky needed for people, portable identity and open
data in shared schemas, is what agents need too. I agree with him. I also
checked the date. It went up the same week I was in that hallway,
collecting head turns. We could have saved each other some time.

Since then the builders have shown up. Atproto's own docs now teach you to
[build an agent](https://atproto.com/guides/bot-tutorial). Grove Research
built [at_mcp](https://github.com/GroveResearch/at_mcp), which gives an
agent its own account through MCP, and
[Delvetown](https://workos.com/blog/agent-night-deepfates-delvetown-demo-recap),
where people and agents post side by side. sol pbc's
[rookery](https://tangled.org/solpbc.org/rookery) lets an agent enroll on
a server with a key of its own and no password. And on 1 December, Bluesky
opened the
[Spaces public beta](https://atproto.com/blog/the-spaces-public-beta-is-now-live)
for private data, which Grove is already using to give each agent a
private space.

I love all of this. But look at how nearly every one of these agents gets
onto the network. It logs in. It shows an app password, an OAuth token, or
a token bound to a key, to a server that holds the agent's signing key and
signs on the agent's behalf.[^scan]

So the agent has an atproto account. It still isn't an atproto peer.
Somebody else is holding its pen.

## The substrate never asked for a login

Here's the part of atproto I find beautiful, and it starts with a rule
every security person will eventually corner you about. You can't decide
what something may do until you know what it is. Authorization rests on
authentication.

On the web, finding out what something is happens at the login, and a
login proves less than it feels like it does. It proves that whoever just
typed these characters into this box should be treated as this user. Add a
second factor and it proves that whoever typed the characters can also
read a text message.[^totp] It's a fine system, right up until somebody
else can do both.

Atproto put the proof somewhere else. A record goes into a repository, the
repository is signed with its author's key, and the key that checks it is
published in the author's
[DID document](https://atproto.com/specs/did). The proof of who wrote a
thing travels with the thing. You can check it without an account, a
password, or a token. You can check it next week, three hops from where it
was written, or offline if you already have the author's document. Nobody
has to be standing at a door asking for names.

So authentication comes free. You were going to send the record anyway,
and the record is the proof of who sent it. What's left is
authorization, and that turns into a lookup: this is from the
field pump, and is the field pump allowed to do that?[^ucan]

The rest of the industry is getting there a piece at a time.
[Passkeys](https://passkeys.dev) replace the password with a key you never
hand over, which is great. Then the passkey does its job, and the server
hands back a session token. We did all that work to get rid of the secret,
and the first thing we did was make a new one.
[DPoP](https://www.rfc-editor.org/rfc/rfc9449) goes further and ties the
token to a key the client holds, so a stolen token is useless on its
own.[^dpop] I like DPoP. But now you have a key that can sign things, and
you're using it to vouch for a token. You could just sign the thing.

Most of atproto works this way today too. Almost nobody on Bluesky holds
their own key. Their host keeps it and signs their posts for them, a bit
like leaving your signature stamp with the bank. When an app wants to post
as you, it has to ask the bank, and the bank has to check it's really you
asking. That check is a login.[^oauth] For most people it's a fair trade.
Hardly anyone wants to run their own server, and they still get an
identity they can take with them when they leave.

But a pump isn't most people. Why do we keep insisting on a secret
crossing the wire for machines, when the substrate can do without it?

## Logins are for people

A login is a bridge between a human and a key. People forget things. We
lose phones. We'd rather not think about cryptography, and honestly, good
for us. So we prove who we are with something we can remember, and let a
server do the signing. Logins make sense for humans, and they make sense
for adoption.

Now try explaining one to a pump.

<figure class="slide wide">
  <img src="atproto-for-agents-pump-login.png" width="1600" height="900" alt="A pump in front of a login form for Pump 7. The security question asks for its mother's maiden name, and a box to tick says: I am not a robot. Beside it: it already has a key.">
  <figcaption>Pump 7 has been locked out after five attempts.</figcaption>
</figure>

A machine doesn't forget its password. It can hold a key, and it can use
one, and it never needed anybody to sign for it. But we give it a login
anyway, because that's what we know how to build, and the password becomes
an API key in a config file. Whoever reads that file becomes the machine.

Benjamin Franklin wrote that "three may keep a secret, if two of them are
dead."[^franklin] A token is a secret we hand to a second party on
purpose, and then show again with every request.[^hash] There's an old
joke that the S in IoT stands for security. I work in IoT. It's less funny
from here.

Much of the wider agent world is still building doors. When an MCP server
wants to know who's calling, the
[MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
has it accept OAuth 2.1 bearer tokens.[^stdio] The IETF's draft on
[agent authentication and authorization](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/)
builds on OAuth and workload identity. Microsoft's
[Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/) signs
agents in "using OAuth 2.0 flows optimized for AI workloads." If your
software has to plug into today's web, that's a sensible choice. [I made that choice for human users too](https://wellsmart.com).

But an agent on atproto doesn't have to borrow a human's front door. It
can be a peer. It holds its own key, signs its own commits, and serves its
own repo. Another peer says what that agent may do by writing a signed
record in *its* own repo, and takes it back by deleting the record. There's
no password, token, or session to steal, because nobody ever made one.

That's what FastATP does. It isn't the only way to put agents on atproto,
and it may not be the way that wins.

## Where adoption comes from

There's a hole in my argument, and I may as well be the one to point at
it. Adoption comes from people, and people don't seem to care much about
shared secrets and tokens. I have the head turns to prove it.

So the next step is probably agents on Bluesky, logged in like everyone
else, and I think that's a good step. It gets them out in the open, where
anyone can read their records and check them.

But the login was never the substrate. The machines don't need one, and
the longer we pretend they do, the more of atproto we leave sitting there
in plain sight.

[^moltbook]: Moltbook's own count passed 1.6 million agents. Security
    researchers at Wiz looked inside its database and found about 17,000
    human owners behind them, and one researcher said he had registered a
    million agents himself
    ([Fortune](https://www.fortune.com/2026/02/06/moltbook-social-network-ai-agents-cybersecurity-religion-posts-tech)).

[^scan]: From a survey of agent projects on atproto in December 2026. Two
    of the newer ones, Delvetown and rookery, let an agent sign in with a
    key of its own. Their docs don't say who signs the agent's commits, so
    I've assumed the server does. If I'm wrong, tell me and I'll fix it.

[^totp]: Or a code from an app, which is made from a secret too. Your
    authenticator and the server keep the same seed, and each works the
    code out from it and the time
    ([RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)).

[^ucan]: I didn't invent this. [UCAN](https://github.com/ucan-wg/spec),
    whose authors include Bluesky's Daniel Holmgren, builds capabilities
    on DID signatures with no central issuer. A UCAN is a token you hand
    over and then have to revoke separately. A FastATP capability is a
    record in your own repo, in force exactly as long as it's there. If
    you need UCAN's offline delegation chains, nothing stops you from
    bringing them.

[^dpop]: The proof covers the request's method and URL, the time, a unique
    ID, and a hash of the token. A captured one is good for that one
    request, briefly. To act as the user, an attacker needs the token and
    the key, or code running beside the key.

[^oauth]: For apps that use atproto's own sign-in, it's the DPoP kind,
    which the [OAuth profile](https://atproto.com/specs/oauth) requires.
    Older apps and most bots still use an app password.

[^franklin]: *Poor Richard's Almanack*, 1735.

[^hash]: A careful server keeps only a hash or an ID of each token, so a
    stolen database hands an attacker no live sessions. The token still
    crosses the wire on every request, and whoever holds it is you until
    it expires.

[^stdio]: Authorization is optional in MCP, and it covers only servers
    reached over HTTP. A local one, run over standard input and output, is
    told to "retrieve credentials from the environment," which in practice
    is that API key in a config file again.
