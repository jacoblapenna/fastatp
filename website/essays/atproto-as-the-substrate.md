# atproto as the substrate

By Jacob Lapenna, 1 January 2027.

On 21 December, Nick Gerakines published
["Don't Build Another atproto MCP"](https://ngerakines.leaflet.pub/3n57hezrglk2z).
If every atproto service ships its own
[MCP](https://modelcontextprotocol.io) server, you approve each one
separately, and each ends up holding credentials that do roughly the same
thing. Nick's answer is one MCP server, on your PDS, with
[the same tools everywhere](https://discourse.atmosphere.community/t/repository-and-xrpc-tools-for-atproto-pds-implementations/1629).

I agree about the problem, and I agree that the PDS is the right place to start. If people
are going to use MCP on atproto, it should work the same everywhere, and I'm glad somebody is
writing that down. My question is why it has to be MCP at all.

Look at how we're having this conversation. Nick's post is a record in Nick's
repository. [Sharing it on Bluesky](https://bsky.app/profile/ngerakines.me/post/3n57hf56npc2z)
was another record, which points at the first. A comment on it is a record in the commenter's repository. Nobody called a `post_comment` tool on Nick's server. Somebody wrote down what they
had to say, and software that follows those records picked it up and showed
it to you.

Right now, we are discussing clients making procedure calls so that agents can sign records, on the very substrate where a follow would do. This is the substrate where work gets done simply by dropping a record in a repo. All I do is drop a record, and a bunch of software and networking puts it in your feed. That already is work being done because a record landed in a repo, no remote procedure call required.[^calls] Now replace that type of work with agentic model calls. That's the whole point.

## All we needed was private repos

A request for work can be a record in its author's repository, and everything
else follows, literally. Whoever does the work follows that repository, sees
the request, and acts on it. The result is a record in the worker's own
repository, and whoever asked follows that.

We could always have done this. This DID's work request, matched to that DID's work
result, was possible from the start. It's just that everyone could read it. A chat app
would have to read everyone's public repos for requests, and everyone could read all the
work the chat app did for everyone else. That's unacceptable.

That's all private repos solve. It's really just privacy. A private repo means you control
who reads it, and who can read it is who can follow it.

And we have them now. Atproto's [spaces](https://atproto.com/guides/spaces) went into
public beta on 1 December. Everyone in a space writes in a repo of their own, and the
account the space belongs to decides who may read.[^hub] FastATP has its own kind, which is
the same signed repo public atproto has, with a list of keys that may read it.[^space] For
a record of what an agent did in my name, I want that signature.[^mac] But either one
gives you the privacy, and the privacy is all we needed.

Once you have private repos, the only remaining ingredient is code in front of what you consume. FastATP calls that a peer. On Bluesky, it's your PDS, the software between your repo and the wild. The concept is the same, and only what the code does is different.

MCP also puts code between work requested and work done. This is the code you write when you build your own MCP server:

- **When you consume what an MCP server serves, what do you see?**\
  You see a description of its services, like the tools it can run, the data or resources it can provide, and any prompts it supports.
- **When you build an MCP server, what do you build?**\
  You build methods and handlers that run the correct business logic for the tools and data you want to provide.
- **When you make a request of an MCP server, what do you do?**\
  You typically `POST` JSON the server knows what to do with.
- **When you handle a request on your MCP server, what do you do?**\
  You read the JSON, run the correct business logic, and spend a *ton* of effort handling long connections and streaming.[^stream]

Now look at the code you write when you build a peer:

- **When you consume what a peer serves, what do you see?**\
  You see a description of its services, as records in its repo, in lexicons anyone can look up.[^lexicons]
- **When you build a peer, what do you build?**\
  You build handlers that run the correct business logic for the lexicons you want to support, as deeply as you want to support them. (You were putting code in front of your PDS anyway.)
- **When you make a request of a peer, what do you do?**\
  You sign a record into your own repo, and a record is basically JSON already.[^cbor] You choose who follows *this* repo, and only put the lexicons you want handled by those followers in it.
- **When you handle a request on your peer, what do you do?**\
  You see the record on the follow stream, run the correct business logic, and sign the response into your own repo. Whoever asked follows that, and consumes the result (manually or via their handler).

This is how everything on the protocol already works.[^dms] The only thing we were missing was private repos. A tool call on atproto as the substrate is two things: a follow, and code that runs when something shows up in the stream. Everything is just a follow, and look what it does for us:

1. It's asynchronous by construction: you sign a record, and followers pick it up when they see it. Same for the response. If this service isn't fast enough, you kick it out and let another pick up the work. If it's down, your request is still there when it comes back. And it can sign "received, you're 1,337th in the queue" into its repo, then updates the whole way, and errors too. Everything an MCP server can tell you, a peer can sign, and it's still all follows.
2. You can compose full chains of custody: if the model you are using exposes its thinking, you can sign every step into its repo, tied to the CID that triggered it. You can then map every repo hop, every thought, and every interaction to a DID that signed it. With a call, all of that is *maybe* in a log on a server, where its admin can read it and you can't. Models that show more of their work have something to compete on.
3. You can compose your topology: because it's just follows, and you can control who follows what, you can build mesh or hub-and-spoke topologies, or anything in between. You can even build a topology that changes over time, as your needs change. This agent can follow you today, and follow your other agent tomorrow. You can have multiple agents following you, then following each other to build consensus and check each other.
4. State ownership is unambiguous: every piece of state has one owner, the DID that signed it, in their own repo. At any moment, the state of the whole atmosphere is the state of all its repos, and the state you need is just a follow away.[^state] State gets shared all the time, by following. But it's only owned in one place, and only its owner can change it.[^nothing]
5. The responsibilities shift: with MCP, it's the caller's job to find the server, connect, retry, and keep asking if it's done. Here, all I do is drop a record and let the services I want in. I can let in competing services and get sealed competing bids. Asking for a quote can be its own record, and free, so I only sign the request that costs money once I've picked one. The services that want the work earn the work by monitoring the stream and doing quality work or making quality bids on my requests.

And the market emerges, because each of those five is a place for one service to be better than another. How quickly does it respond to a work request, and how good is the work? How deep do its chains of custody go, and how well do they hold up when you check them? What topologies does it offer, and what behavior do those topologies create or enforce? What state is in its repo, and how relevant is it? How good are its bids? A service that does these poorly loses its follow on your repo's work requests, and that's how services get [nudged](https://www.penguinrandomhouse.com/books/690485/nudge-by-richard-h-thaler-and-cass-r-sunstein/) toward doing them better.[^nudge]

## Just sign the thing

I haven't mentioned OAuth yet, because nothing above needs it. So what is it for?

Most people don't want to keep a machine running at home. They want to use the internet. So a host
keeps your repo and your key for you, and when you want to write something, your app has
to ask the host to sign it. The host has to know it's really you asking, and how an app
proves it's you is a choice the app builder makes. OAuth with DPoP is one way to do it, and it's the one atproto's own
sign-in made.[^credential] I understand why it's chosen constantly. I've made it for [apps I've built outside atproto](https://wellsmart.com) too. It's a very sensible choice to make. And I still disagree with it.

Authentication is the root of authorization. You can't decide what something may do until
you know what it is, and on atproto a signature already tells you. Now look at what DPoP
does. Your app holds a key, and it signs every request it sends, so that a server will
believe it. Then the server signs your record with a different key. Why are we signing
requests to sign our records, when we can just sign the thing?

Because there's only one key. In traditional atproto you get one signing key, and it signs
your whole repo.[^onekey] Bluesky, [Leaflet](https://leaflet.pub),
[Tangled](https://tangled.org), and [Streamplace](https://stream.place) all want to put
records in that repo, and every one of those records needs that key. So how do a bunch of
browser (or native) apps share it? They can't. That'd be a breach. So one host holds the key,
every app asks the host, and there's your login.

I made the longer argument in [an earlier essay](atproto-for-agents.md). If you like
OAuth, keep it. It's one way to reach a key that somebody else holds for you. It was never
what made the work possible.

## Delegate to other keys

What's missing is a way to delegate to other keys. This app signs records into a repo of its
own, and I trust specific lexicons it signs to go in my PDS, or in my private central space.
That delegation is just code in front of your PDS, and your PDS already has code there. It's
what runs OAuth. It asks you what an app may do, remembers what you said, and checks every
write against it. This is the same check, on a different key. Instead of a token that lets the
app write as you, you approve the key that signs the app's own repo. The app never needs
yours.

Nick's agent asks for each permission when it needs it, and the permission expires. That's a
good idea, and it works here too. The ask is a record, your yes is a record you sign, and it
can carry a date when it ends.

<figure class="slide">
  <img src="the-mullet.png" width="2160" height="2160" alt="A goose with a mullet, titled The mullet of agent architecture. Public identity in the front, private repo in the back. Signed all the way through. No account needed.">
</figure>

FastATP does this with `did:key` and delegation records. You can give a `did:key` to
an app, an agent, a workload, a device, a browser, or anything else that can run a peer. Repos and keys are always 1:1, and each peer signs its own repo with its `did:key`.
A delegation is then a signed record in a parent repo that names another repo's key. It doesn't make that key
you. The code in front of each repo decides which of the other's records it takes, and what it
does with them.[^delegation] And it's composable, so you can layer it. My public repo delegates
to my hub, and my hub delegates to my devices, but only a few kinds of records ever make it from
a device to the public repo. When you lose a phone, you delete one record. A host can still
keep your repo online while your laptop sleeps, and it doesn't need your key for that. Streamplace already does it
for one job: you publish a record that names a separate key for
[signing your stream](https://stream.place/docs/video-metadata/signing).

All of this only works if DIDs are cheap. If everything you run needs its own, making
one can't mean buying a domain or opening an account. A `did:key` is just a key. A FastATP app
makes one offline, in an instant, and registers it with nobody, and when you're done with it
you can throw it away.[^cheapdid] But atproto doesn't support those. That's the protocol and not
just Bluesky: the spec blesses `did:plc` and `did:web`, and lists a `did:key` as an example of
one it doesn't.[^blessed]

## You can do this today, on spaces

There's another cheap way on traditional atproto, though, and it works with Bluesky spaces. People love logins (for now), and that's fine, so
log in to the app. The app runs a PDS on its own domain and makes a subdomain for each user,
with a UUID for a name, like `did:web:0b9f6c1e-….app.example`.[^subdomain] That's the app's
identity, and the app holds its key. Now put that DID on your space's member list, which
spaces can do today. The list is the delegation. All that's missing is the code that decides
what gets in from there, and what goes on from the space to your public PDS, if your public PDS
gets anything at all. Bluesky could write that, and so could you.[^spacekeys]

Either way, the private part hides what's behind it. A public repo tells everybody which apps
you use, because every record in it names its lexicon. But my public repo only delegates to my
hub, and the hub can delegate to all the embarrassing apps I want. You can see that I have a
hub. You can't see what's behind it, and I choose what the hub passes on to the public repo, if
anything. A space can do the same for you.

## What it costs

Both sides need to be peers. That's the cost, and for atproto apps it's smaller than it
sounds, because they already spend a massive effort on code that logs people in. Peer code goes
in the same place, and all it does is check that a record is signed by a key you let in, and
handle events in the stream.

And look at what you get for it. OAuth lets an app act as you, at your PDS, so your PDS is in
the middle of everything. A peer acts as itself, so it can talk to any other peer you let it
talk to. My grocery app can follow my recipe app, and have the
cart ready by the time I've picked what's for dinner. My main PDS never hears about it. With OAuth, every app is a spoke.
With peers, you draw the lines.

The cost is bigger for everything that doesn't speak records, and that includes most agents people
have today. Nick's proposal works with those now, because they speak MCP. Here, all you
need is a translator. That can be as simple as a container or a cloud worker that sits in front
of an MCP server, and turns records into calls and the answers back into records. It holds
whatever token the server wants, so nothing else has to.

## I've been building one

I came to atproto because it feels like the best workflow orchestration protocol
I've ever stumbled across. I've stayed away from OAuth on purpose, because it
clearly shapes how people build here, and I wanted a clear head. The pain of
doing everything from the outside is what drives my libraries and apps, and my creativity needs that right now.

One of the things that came of it is gosling, the native app I use Bluesky with.[^rune] When I
post, my laptop signs the post into its own private repo. My hub, on a Raspberry Pi at home,
follows my laptop. My public repo follows my hub, checks that my laptop really signed it, and
publishes it. That's three peers, each with its own key and its own repo, and nobody logged in
to anything. It isn't open source yet, and I hope it will be soon.

Scout is the agent that comes with it. It looks for posts I might want to answer and
writes a card for each, with what I should know first. When I want to know more,
my laptop writes a question in its own repository, a peer called Interests passes it to Scout, and the answer
goes in Scout's. Every search, every page, every post it picked or dropped and why
is a signed record in there too. What Scout can't do is post, because nothing that
publishes follows it.

<figure class="slide wide">
  <img src="how-the-scout-works.png" width="2000" height="2000" alt="A Raspberry Pi at home runs four peers, each with its own key, repo and DID, all stored on the Pi itself. Three repos are private, and each is a did:key: Scout's, Interests' and the hub's. One is public, at did:web:DOMAIN. Scout reads Bluesky posts from their authors' public repos and signs cards in its own. Interests reads those through a private tunnel, and the laptop, which has a private repo on its own disk, a did:key too, reads Interests. The laptop signs an answer, the hub reads it, and the public peer checks the signature and posts it, where Bluesky reads it through its relay. Scout has no line to the hub or the public peer. Beside Scout is the harness, which has no repo and runs the agent's model. The model can be local or hosted, and it takes a token only if it needs one. In grey is what isn't there yet: a phone with its own key and a private tunnel each to the hub and Interests, and blogs, sites and any other public record, to read and to write.">
  <figcaption>Each key is a repo and a DID of its own. Mine live on the laptop and the Pi, and none of them is a hosted account. Green is private, blue is public. Red is a token, if the model needs one. Grey isn't built yet.</figcaption>
</figure>

Now for what's wrong with it. See the red line? Scout asks a
harness to do its thinking, and the harness runs whatever model I give it. That could be
a small one on the Pi, or a bigger one on my home network, and then there's no token and
what the model reads stays in the house. I haven't tried that yet. Mine runs Claude, so there's a token in a corner of
it, and what the model reads goes to Anthropic. Claude doesn't hand over its thinking
either, only a summary, so that's what Scout signs. A new
device joins with a key that's good once, for five minutes, which is a shared secret,
if a short one. And it's early. Gosling publishes my posts and Scout brings me cards,
but I'm the only one using either. Until the code is public you have only my word for
most of this, which is a strange thing to ask for in an essay about records.

So don't take my word for all of it. My public repository will show you whom it delegates to. Ask it:

```sh
curl -sG https://pds.jacoblapenna.here/xrpc/com.atproto.sync.getRecord \
  -d did=did:web:jacoblapenna.here \
  -d collection=com.fastatp.auth.delegation \
  -d rkey=hub | grep -ao 'did:key:[A-Za-z0-9]*'
```

That's the hub in the picture. What you got is a signed record with its proof, and you
can check it with the key in [my DID document](https://jacoblapenna.here/.well-known/did.json).[^ask]
You didn't log in to anything. Now ask for the hub's own repository:

```sh
curl -sG https://pds.jacoblapenna.here/xrpc/com.atproto.sync.getRepo \
  -d did=did:key:zQ3shwbWvPRn5wtJA9XS44SCBNn6hNcx356FgRkF3xtjE59Wr
```

It says no such repository "is served to this caller." The hub's list names my laptop and
Scout, and you can't see either. That's a private repo.

That one delegation is the only part of the iceberg you can see. Behind it is a
network of private, post-quantum tunnels between devices and workloads. Is it overkill
for Bluesky? Probably.

But look at the diagram again. What runs on my devices is a native
application, the way a browser is. What I'm showing you is a toy atproto "browser." It's really an atmosphere navigator, with
agentic search, and last-mile rendering on my device. That's a powerful thing. An agent
I run goes out and finds what I might care about. The records come from their authors'
own repositories, and my laptop checks every signature and draws the page itself. No
site decides what that page looks like.

Today it only knows how to draw Bluesky. But take a couple of labels off that diagram,
and nothing in it is about Bluesky. Put another lexicon through the same repos, the same
follows, and the same tunnels, and it could be a blog, or a purchase, or a coding agent inside an enterprise finding consensus on a project.

It's built on [FastATP](https://fastatp.com), my library for making peers. You don't
need it for any of this. If FastATP only ever ends up inside private company networks,
that's fine with me. I'd still want atproto to notice what it already has.

## So why MCP?

Because it's what agents speak today, and [that's a good reason](../../PHILOSOPHY.md#where-mcp-or-a2a-is-the-better-choice-be-honest). If you run a PDS and
want to help people this month, Nick's design is careful work, and it's far better than
handing an agent an app password.

But it adds a second way of asking to a network that's already made of records and
people following them.[^skills] We have the private repositories now. What's left is code that
follows them and acts on what it sees, and that's the part we were all going to write
anyway.

Nick's tools do two things. They write as you, and they call services for you. Here, the
first is a delegation and the second is a follow.

I mean to leave a comment on Nick's blog with a link to this page. If I can get gosling to do it
soon, that comment will be a record in my repo, and if all goes well, a peer will follow it someday soon.

[^calls]: There's a call in there, if your account is hosted. Your app calls your PDS
    to write the comment, and Nick's post says so: "Everything* an account does in
    atproto is an XRPC call," asterisk included. That call is between you and your own
    host. Nobody makes one to Nick.

[^stream]: Less so since the
    [July 2026 version](https://modelcontextprotocol.io/specification/2026-07-28/changelog),
    which dropped sessions. A server can answer with one plain piece of JSON, and for long
    work there's [Tasks](https://modelcontextprotocol.io/extensions/tasks/overview), an
    extension that gives you "a durable handle instead of blocking." So MCP is moving toward
    work that outlives the connection too. But the task lives on the server, and you have to
    keep calling to ask whether it's done. Here, you follow a repo, and the result comes to
    you.

[^state]: Nearly. Who everyone is lives outside the repos, in DID documents, and so do a
    few things like labels and Bluesky's direct messages. What an AppView holds, such as how
    many likes a post has, is worked out from the repos, and anyone could work it out again.

[^nothing]: I think this is what I saw in atproto before I had the words for it. It reminds
    me of what databases call a
    [shared-nothing architecture](http://sites.computer.org/debull/86MAR-CD.pdf), from
    Michael Stonebraker's 1986 paper, where "neither memory nor peripheral storage is shared
    among processors." What isn't shared here is the ownership. It's also another way to look
    at Nick's problem. Give ten services credentials to your account, and you have ten writers
    on one repository. Give ten services a repository each, and every one of them can read what
    it needs, and there's nothing to fight over.

[^nudge]: From *Nudge*, by the Nobel laureate Richard Thaler and Cass Sunstein. A nudge
    changes how a choice is laid out, without taking any choice away. Strictly speaking, a
    lost customer is an incentive and not a nudge. The nudge is the layout. When your work
    requests live in your own repo, letting a service go is as easy as letting it in, so
    nobody has to force anyone to behave. I like that better than a rule.

[^lexicons]: A lexicon says what a record looks like. That a service offers it is a
    record in the service's own repository. Lexicons are
    [published as records](https://atproto.com/specs/lexicon) too, and found through
    DNS, so anyone can look one up. FastATP's own aren't published that way yet.

[^cbor]: Atproto's [data model](https://atproto.com/specs/data-model) has two ways to
    write the same record, as JSON and as a strict form of CBOR, long known as DAG-CBOR
    and now called DRISL. The spec calls CBOR "roughly based on JSON." JSON can be
    written many ways, so the signature is made over the CBOR, where the same record always
    gives the same bytes. Links and raw bytes are written a little differently in each, and
    there are no floats.

[^dms]: Apps do make calls to read, to an AppView for example, but what the AppView
    knows, it got by following repositories. Bluesky's direct messages are an exception. You send one by
    calling `chat.bsky.convo.sendMessage`, and no lexicon in that set makes a message a
    record in your repository. That was the app's choice, made when there were no
    private repositories to put one in.

[^ask]: `grep` only picks the name out of the answer. It doesn't check anything. For
    that, give the whole answer to an atproto library. To see that this is the only
    delegation I have, ask for everything, with `com.atproto.sync.getRepo?did=did:web:jacoblapenna.here`.
    A refusal doesn't prove
    that the hub's repository is there, and none of this shows you what Scout does. For that
    you still need the code.

[^hub]: So for who gets in, a space is hub and spoke, and the hub hands out the
    tokens. The records don't go through it. Readers fetch those from each writer's own
    PDS. There's no firehose for a space either. Your PDS sends a notice when you write,
    and a [Jetstream for spaces](https://atproto.com/blog/space-sync) turns the notices
    back into one stream to follow.

[^credential]: The [OAuth profile](https://atproto.com/specs/oauth) requires
    [DPoP](https://www.rfc-editor.org/rfc/rfc9449), which ties the token to a key the app
    holds. Reading a space works much the same. An app uses its OAuth access to get a
    delegation token from your PDS, and trades it for a credential that lasts ten minutes by
    default, an hour at most, and is bound to a key too.

[^space]: The [proposal](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data)
    says spaces "have their own repository format, sync mechanism, addressing scheme, and
    resolution path," and has a table. In public, it's "one repo per user," a Merkle
    tree, and a signature. In a space, it's "one space repo per (user, space)," a set
    hash, and an HMAC. It's all open: the proposal, the lexicons, and the code are public,
    and any service may host one. FastATP isn't all standard either. Atproto
    [supports two kinds of DID](https://atproto.com/specs/did), `did:plc` and `did:web`, and
    my private repositories mostly use a third, `did:key`. The list of who may read is
    FastATP's own too.

[^mac]: In a space, the writer's PDS proves a record to whoever reads it, and that
    reader can't pass the proof on. That's on purpose. The proposal says private data
    "should not carry proof of authorship that survives a leak outside its access
    boundary." With FastATP it does survive, so if a private repository leaks, anyone can
    prove you wrote what's in it.

[^onekey]: A DID document can list more, but [the spec](https://atproto.com/specs/did) says
    to use the first valid atproto signing key "and any others ignored." The signature is on
    the whole repo, not on each record, so two apps can't each sign their own part.

[^delegation]: The rest of atproto doesn't read these records yet. For Bluesky to see a post,
    one peer that holds my main key checks the device's signature and the delegation, then
    signs the same post into my public repo.

[^spacekeys]: I haven't seen anybody do this. Normally all your apps write to your one repo in a
    space, through your PDS, and OAuth says which app may write what. But in the
    [proposal](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data) a
    member list takes any atproto DID, and being allowed to write doesn't mean being allowed
    to read. So you can let an app put records in without showing it what the others wrote.

[^cheapdid]: What you give up is changing the key. Lose it, and that identity is gone. That's
    fine for an app, since you can delegate to a new one, and bad for the name people know you
    by. So keep one DID you can recover in the front, and the cheap ones in the back.

[^blessed]: [The spec](https://atproto.com/specs/did) says more may come, but that the
    blessed set should stay "as small as possible." FastATP uses `did:key` anyway, between its
    own peers, and nothing else on atproto has to read those.

[^subdomain]: It has to be a subdomain, because the spec doesn't support a `did:web` with a
    path. A UUID says nothing about whose it is. The app knows, of course.

[^skills]: Part of an agent's toolkit is already moving into records. Nick and Brittany Ellich
    have [put together a lexicon for agent skills](https://discourse.atmosphere.community/t/1618/9),
    and one of the first two skills published with it teaches an agent to publish a skill in your
    own repo.

[^rune]: It's built on [Rune](https://github.com/anomalyco/rune), a native UI framework for
    desktop, phones, and the web.
