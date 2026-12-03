# Spotify Wrapped, listening twins, and the price of authenticity

By Jacob Lapenna, 3 December 2026.

This is the time most anticipated by music listeners across the globe. The
time when you become aware that the one song you had on repeat bordered on
obsession. The time of year when you realize you're stuck in your youth's
taste. Yes, [Spotify Wrapped](https://www.spotify.com/us/wrapped/) is out.

I've been a Spotify listener since 2016, and my Wrapped always puts me in
the top 2% of listeners by minutes listened. And every year I've wondered
who the rest of that 2% are and what they're listening to. You can't
listen to this much music and not feel like the recommendations are stuck
in a rut. Some days I have a deep yearning for something I've never
listened to before. Not something on the top charts, but something deep, by
some unknown budding artist from a completely different part of the world.
Some pattern of waves that is verified to have never moved my eardrums
before.

And then, this year, Spotify teases us with our listening twins. They say
there's a user out there who matches our listening profile, and they drop a
single song that person has listened to a lot, and not much more. But then,
in the age of cheap software, of course vibed sites spring up to help
you learn more about your Spotify twin and perhaps even connect you with
them. There are several sites jumping on the trend with similar names, like
[audio-twin.app](https://audio-twin.app/),
[audiotwin.app](https://audiotwin.app/), and
[audiotwins.app](https://audiotwins.app/).

All these sites have one thing in common: they ask for a few pieces of
information from your Wrapped summary, and the "anonymous" pieces of
information about your twin that Spotify divulges. I use scare quotes on
"anonymous" because, in the age of information, AI, and machine-speed
intelligence, it's remarkably easy to
[dox someone off very little information](https://en.wikipedia.org/wiki/Data_re-identification),
particularly when they have very specific digital habits. Listening is a
very specific digital habit. While
[Swifties](https://en.wikipedia.org/wiki/Swifties) are numerous, Swifties
who cross specific genres, have similar listening minutes, reside in a
specific city, identify as a specific "star sign", and even listen during a
specific time of day are rare. But I digress. What's really happening on
these match sites is an authenticity proof. The more you know about
someone's listening habits, the more certain you are that this is your
authentic listening twin. And notice what that proof is made of: more of
the exact details that make you identifiable. This authenticity is created
at the cost of your privacy. Moreover, the popularity of such sites is
further evidence of society's present craving for authenticity and real
human interaction. The sites were cheap to build. The risk of fake matches,
or your information being harvested and sold, is real. As software gets
cheaper, authenticity becomes the scarce thing, and this is a perfect case
study of it playing out in real time.

I'd argue there's a better way to achieve such things. What if you could
just commit your Spotify Wrapped into a
[repo](https://atproto.com/guides/data-repos), in a
[lexicon](https://atproto.com/specs/lexicon) (a public schema anyone can
read), and make it as public as you want it to be? Something that
cryptographically proves this Wrapped is my Wrapped and no one else's, in a
lexicon that app builders who want to create the connections can search,
match, and discover in a composable way. Three things do the work here, and
each does one job. The lexicon says what the data means, so two Wrappeds
can be compared without a screenshot in sight. The
[hash](https://en.wikipedia.org/wiki/Cryptographic_hash_function) says this
exact data, unchanged. Flip one byte and you get a
[completely different hash](https://en.wikipedia.org/wiki/Avalanche_effect).
The [signature](https://en.wikipedia.org/wiki/Digital_signature) says who.
This data is mine, without a
[secret](https://en.wikipedia.org/wiki/Shared_secret) ever having to cross
the wire. A matcher doesn't need my city or my star sign to believe my
Wrapped is mine. It checks a signature. I publish only the fields I want
to, and the ones I publish are provably real.

Imagine making a lexicon around actual music, the
[Fourier transforms](https://en.wikipedia.org/wiki/Fourier_transform) and
[fingerprints](https://en.wikipedia.org/wiki/Acoustic_fingerprint) the
actual recommenders use, and signing commits on these. Blend these lexicons
of specific songs to form a new one, and there's a signed fingerprint of
the essence that makes me crave more.

I don't even know what this is myself, but I know when I hear it. A
particular set of sounds can be the audio version of a powerful drug. It
amps me up, focuses me, makes me want to get another tattoo, or some
variation of all this and everything in between. And yes, I'm guilty of
putting a song on repeat for hours while coding, when some particular blend
of sounds I can't put into words crosses my
[cochlear nerve](https://en.wikipedia.org/wiki/Cochlear_nerve) and
activates the particular set of neural responses that is my brain and body.

The hash won't find that for me. It's broad on purpose. A taste one note
away from mine hashes to something completely different from mine. The
finding happens in the lexicon, where fingerprints can be compared. The
hash and the signature are what make a match worth trusting once it's
found.

And once taste is signed data, a recommendation stops being a call to one
company's algorithm. I publish a signed request: here's my blend, here's my
signed history, find me something that fits the first and appears nowhere
in the second. Any recommender can answer with a signed result, even
signing the exact model and weights that made the pick. Because my history
is authentic, "never moved my eardrums before" stops being a hope and
becomes something any recommender I give access to my repo can check.

I can't say why Spotify didn't build deeper twin discovery itself, though
liability and privacy are likely. Either way, not doing so created a grey
market where proprietary Wrapped data that once traveled only in
screenshots is now entered willingly by Spotify's own users on sites that
sprang up overnight. The twin sites may be gone by next December, and
that's one of the most beautiful parts of this whole trend. I love a world
where software is more accessible than ever. In a matter of hours, you can
build and deploy a site that fosters authentic connection, or one that
harvests privacy.

In an age of easy software, we need sovereignty in operations on data, not
calls. We need lexical freedom and cryptographically provable authenticity
without shared secrets. When software is cheap, choosing how to render data
is cheap too. With a peer, I can render a lexicon as richly or as plainly
as I like, and calling a server that renders it only one way starts to look
like a legacy way of doing things. Here, that means sovereignty over what
data I share in a lexicon, who sees it, and what I do with the data I see.
It means proof that my Wrapped is mine, that my twin's is theirs, and that
the song they had on repeat really did cross their cochlear nerve too.
That's what authenticity can look like in tomorrow's digital age.
