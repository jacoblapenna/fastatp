# A proof a machine checked: N switches and N wells, in Lean

The essay [The switch with no labels](../essays/the-switch-with-no-labels.md)
makes a handful of mathematical claims. This page is where they are checked.
The checking is done by [Lean](https://lean-lang.org), a language for writing
down a claim and a proof so exactly that a program can confirm the proof
really does prove the claim.

You don't need the essay to read this page, and you don't need to know Lean.
The page teaches how to read a Lean theorem on the simplest one in the file,
then walks through the rest in order: any number of switches, then any number
of wells.

## Step 1: how to read a theorem

Here is one of the shortest theorems in the file. It is the algebra behind the
essay's crystal: square a sum and you get something neither part had.

```lean
theorem crystal (a b : ℝ) : (a + b) ^ 2 = a ^ 2 + b ^ 2 + 2 * a * b := by ring
```

Every theorem on this page has the same four parts.

| Part | Here | What it means |
| --- | --- | --- |
| The name | `crystal` | What other theorems call it by |
| What you are given | `(a b : ℝ)` | Any two real numbers, with nothing else known about them |
| The claim | everything between `:` and `:=` | What is true of them |
| The proof | everything after `:= by` | The steps that show it. `ring` means "ordinary algebra settles this" |

The part to read is the claim. The proof is for the machine. Lean accepts the
file only if every step of every proof follows, so a reader who trusts the
checker can skip the proofs and read only what was proved. On the rest of
this page each theorem is shown up to `:= by`, and the proof is left in the
file.

**"Any" is the whole point.** A test tries some numbers. This theorem is about
every pair of real numbers at once. When a later theorem says "any guess" or
"any number of wells", it means the same thing: not the ones somebody tried,
all of them.

**What checking does not do.** Lean confirms the proof matches the claim. It
does not confirm the claim says what its author meant, or that the model
describes real water in real ground. That is why the claims are short and
this page reads each one out in plain words: the claims are the part a person
has to check.

## Step 2: any number of switches

One bulb, and as many switches as you like wired to it. Each switch is 0 for
down or 1 for up, and the arithmetic is done where 1 + 1 = 0 (Lean calls it
`ZMod 2`), which makes adding the same as exclusive or. The light is the sum
of every switch:

```lean
def light (s : ι → ZMod 2) : ZMod 2 := ∑ i, s i
```

Two things in that line come back in every theorem. `ι` is the set of
switches. Nothing says how big it is, only that it is finite, so a theorem
about `ι` is a theorem about 2 switches, 100 switches and every other number.
And `s` is one arrangement of the whole house: a position for every switch.

Flip any one switch, wherever the rest are, and the light changes. This is
why a three-way switch has no ON printed on it:

```lean
theorem toggle_flips (k : ι) (s : ι → ZMod 2) :
    light (toggle k s) = light s + 1 := by
```

Now hide one switch, `k`. A guess that can't see it is a guess that comes out
the same whichever way `k` is set:

```lean
def Blind (k : ι) (guess : (ι → ZMod 2) → ZMod 2) : Prop :=
  ∀ s, guess (toggle k s) = guess s
```

That definition is deliberately wide. `guess` is any rule at all for turning
what you see into an answer. Nothing limits how clever it is.

Take any arrangement of the house, and the same house with the hidden switch
the other way. The guess is the same in both and the light is different, so
the guess is right in exactly one of the two:

```lean
theorem right_in_one_wrong_in_the_other {k : ι} {guess : (ι → ZMod 2) → ZMod 2}
    (blind : Blind k guess) (s : ι → ZMod 2) :
    guess s = light s ↔ guess (toggle k s) ≠ light (toggle k s) := by
```

Pair up every arrangement that way and count. With n switches there are 2ⁿ
arrangements, and a guess that misses one switch gets exactly half of them
right:

```lean
theorem coin_flip_until_you_know_them_all {k : ι}
    {guess : (ι → ZMod 2) → ZMod 2} (blind : Blind k guess) :
    2 * (Finset.univ.filter (fun s : ι → ZMod 2 => guess s = light s)).card
      = 2 ^ Fintype.card ι := by
```

Read the claim from the inside out. `Finset.univ.filter (...)` is the set of
arrangements where the guess equals the light, and `.card` counts it. Twice
that count equals 2 to the number of switches. So the count is half of all of
them. Not at most half: exactly half, for every blind guess and every number
of switches. Ninety-nine switches out of a hundred are worth the same as
none.

"Use a smarter model" doesn't get around it. Read every switch but `k` with
any sensor, turn the readings into evidence of any kind, and hand that to any
model. The result is still a blind guess, so the theorem above already
covers it:

```lean
theorem a_smarter_model_is_still_blind {Evidence : Type*} (k : ι)
    (sensor : ({i : ι // i ≠ k} → ZMod 2) → Evidence) (model : Evidence → ZMod 2) :
    Blind k (fun s => model (sensor (fun i => s i.val))) := by
```

And the way out is for the hidden switch to say where it is. If every switch
posts its position, and what is posted reads back as what was meant, anyone
who hears them all knows the light:

```lean
theorem a_shout_is_enough {Msg : Type*} (post : ZMod 2 → Msg) (read : Msg → ZMod 2)
    (faithful : ∀ x, read (post x) = x) (s : ι → ZMod 2) :
    ∑ i, read (post (s i)) = light s := by
```

`post` and `read` can be anything: a signed record, a tool call, a database
row, a shout through the door. The only thing asked of them is the line named
`faithful`. This theorem is why the essay's case for FastATP is an
engineering argument and not a mathematical one. The math says what has to
meet in one place. It doesn't say how it gets there.

## Step 3: any number of wells

Pump a well and the water level drops, at that well and at its neighbors. The
further down the water is, the more it costs to lift. There are as many wells
as you like, and three things describe the field:

- `Q i` is the flow at well `i`.
- `r i` is the lift at well `i` with nothing pumping.
- `A i j` is how much one unit of flow at well `j` adds to the lift at well
  `i`. The diagonal of `A` is each well drawing itself down. Everything off
  the diagonal is one well pushing on another.

This assumes pumping has been steady for a while and that drawdowns add,
which is a good model of a confined aquifer.

The lift at each well adds up, well by well. Power does not, because power is
flow times lift, and the lift already has everybody's flow in it:

```lean
def liftOf (Q : ι → ℝ) : ι → ℝ := r + A *ᵥ Q

def power (Q : ι → ℝ) : ℝ := Q ⬝ᵥ liftOf r A Q
```

Run two pumping plans together and you pay for each alone, plus a cross term.
It is the same term as the crystal's:

```lean
def cross (Q P : ι → ℝ) : ℝ := Q ⬝ᵥ (A *ᵥ P) + P ⬝ᵥ (A *ᵥ Q)

theorem power_add (Q P : ι → ℝ) :
    power r A (Q + P) = power r A Q + power r A P + cross A Q P := by
```

For two wells, the cross term is the product of their flows, times how hard
each pushes on the other:

```lean
theorem cross_wells (i j : ι) (q p : ℝ) :
    cross A (justWell i q) (justWell j p) = (A i j + A j i) * q * p := by
```

### What one well can and can't know

Adding up the bill is not the hard part. Put a power meter on every pump and
sum them, and the cross term is in the total, because each well's measured
lift already has its neighbors' drawdown in it. The theorems here are about
something narrower: what can be worked out from a well's own flow alone.

Let every well report anything it likes about its own flow, through any
function, and add the reports up:

```lean
def meters (f : ι → ℝ → ℝ) (Q : ι → ℝ) : ℝ := ∑ i, f i (Q i)
```

Take any two wells and compare four cases: both off, only the first on, only
the second on, both on. If the summed reports come within `ε` of the true
power in all four, the cross term can be no bigger than `4 ε`. Turned around:
in at least one of the four cases, the reports are off by a quarter of the
cross term or more.

```lean
theorem one_at_a_time_misses (f : ι → ℝ → ℝ) {i j : ι} (hij : i ≠ j) (q p ε : ℝ)
    (off : |power r A 0 - meters f 0| ≤ ε)
    (onlyI : |power r A (justWell i q) - meters f (justWell i q)| ≤ ε)
    (onlyJ : |power r A (justWell j p) - meters f (justWell j p)| ≤ ε)
    (both : |power r A (justWell i q + justWell j p)
              - meters f (justWell i q + justWell j p)| ≤ ε) :
    |(A i j + A j i) * q * p| ≤ 4 * ε := by
```

The four lines named `off`, `onlyI`, `onlyJ` and `both` are the four cases.
The last line is the conclusion.

The bill does split cleanly into what the wells would cost as strangers and
what they cost as neighbors:

```lean
def alone (Q : ι → ℝ) : ι → ℝ := fun i => r i + A i i * Q i

def interference (Q : ι → ℝ) : ℝ := Q ⬝ᵥ (liftOf r A Q - alone r A Q)

theorem the_bill_splits (Q : ι → ℝ) :
    power r A Q = Q ⬝ᵥ alone r A Q + interference r A Q := by
```

A well that already knows its own two numbers, `r i` and `A i i`, can work
out from its own gauge how much extra lift its neighbors are adding in total.
It can't say which neighbor, or what happens when anybody's flow changes. And
the table `A` has to be learned from history, which one well's history can't
do. Halve the
coupling, double the neighbor's flow at every moment, and well `i` records
the same flow and the same lift, forever:

```lean
theorem a_well_cannot_learn_its_neighbor {T : Type*} {i j : ι} (hij : i ≠ j)
    (hA : A i j ≠ 0) (Q : T → ι → ℝ) :
    ∃ (A' : Matrix ι ι ℝ) (Q' : T → ι → ℝ), A' i j ≠ A i j ∧
      ∀ t, Q' t i = Q t i ∧ liftOf r A' (Q' t) i = liftOf r A (Q t) i := by
```

`∃` means "there exists". The claim is that a different table `A'` and a
different history `Q'` exist which well `i` cannot tell from the real ones.
To learn `A i j` you have to put well `i`'s lift beside well `j`'s flow, from
the same minute, in one place.

### Same water, less power

Hold the total water fixed and ask how to spread it across the wells. The
question to ask each well is what its next gallon costs:

```lean
def price (Q : ι → ℝ) : ι → ℝ := liftOf r A Q + Aᵀ *ᵥ Q
```

The first part is the well's own lift, which it can measure. The second is
the extra lift that gallon adds to all the water already being pumped, at
that well and every other. No well can know that part alone.

So shift a little flow from the expensive wells to the cheap ones, keep the
total fixed, and do it again:

```python
price = lift + A.T @ Q  # what each well's next gallon costs
Q -= step * (price - price.mean())  # same water, less power
```

Two theorems back those two lines. The first says the town gets exactly the
water it got before. The second says when to stop: once the next gallon costs
the same everywhere, no other spread of the same water costs less.

```lean
theorem same_water [Nonempty ι] (Q p : ι → ℝ) (step : ℝ) :
    ∑ i, (Q i - step * (p i - (∑ j, p j) / Fintype.card ι)) = ∑ i, Q i := by

theorem same_price_is_best (Q Q' : ι → ℝ) (c : ℝ)
    (samePrice : ∀ i, price r A Q i = c)
    (noFreeLunch : ∀ d : ι → ℝ, ∑ i, d i = 0 → 0 ≤ d ⬝ᵥ (A *ᵥ d))
    (sameWater : ∑ i, Q' i = ∑ i, Q i) :
    power r A Q ≤ power r A Q' := by
```

`noFreeLunch` is the condition that moving water around never produces
negative drawdown. Pump limits are ignored here. A real field also needs
those, a tariff that changes by the hour, and patience, since an aquifer
takes hours or days to answer.

## Step 4: the pumps push back

So far the flows held still. Real pumps don't. A pump lifting water higher
moves less of it, so too much interference drops the water, which slows the
pumps, which lets the aquifer recover, which lets the pumps speed up, which
drops the water again. It sounds like it would seesaw forever.

Give each well a pump curve, flow as a function of lift, and ask only that
more lift never means more flow. The field is settled when every pump is
delivering exactly the flow that makes the lift that makes that flow:

```lean
def Settled (f : ι → ℝ → ℝ) (Q : ι → ℝ) : Prop := ∀ i, Q i = f i (liftOf r A Q i)
```

It can't settle in two different places, however many wells there are and
whatever their pump curves, as long as every pumping plan costs some drawdown
(the line named `posDef`):

```lean
theorem only_one_home {f : ι → ℝ → ℝ} (curves : ∀ i, Antitone (f i))
    (posDef : ∀ d : ι → ℝ, d ≠ 0 → 0 < d ⬝ᵥ (A *ᵥ d))
    {Q P : ι → ℝ} (hQ : Settled r A f Q) (hP : Settled r A f P) : Q = P := by
```

And the field is always being pulled toward that one place. An aquifer
answers slowly, so it is less like a pendulum and more like a spring in
molasses. For one well with a straight pump curve, moving gently, a field
that starts above its balance never dips below it:

```lean
theorem no_overshoot {θ c m rest a home x : ℝ}
    (hh : home = c - m * (rest + a * home))
    (gentle : θ * (1 + m * a) ≤ 1) (above : home ≤ x) (k : ℕ) :
    home ≤ (turn θ c m rest a)^[k] x := by
```

### Settled is not the same as cheap

Each pump answers to its own lift. The cheapest spread answers to the price,
which is the lift plus what each gallon does to everybody else's. The pumps
never see that second part.

Here is a small field where both can be worked out. Three identical wells in
a row, 100 feet to water at rest. Each well draws itself down 0.1 feet per
gallon a minute, its neighbor 0.05, and the far well 0.025. Every pump makes
1000 gallons a minute at no lift and loses 2 for every foot.

```lean
def rowSettled : Fin 3 → ℝ := ![22000/37, 21000/37, 22000/37]

def rowBest : Fin 3 → ℝ := ![26000/37, 13000/37, 26000/37]
```

Left alone, the flows settle at about 595, 568 and 595 gallons a minute. The
cheapest way to pump the same water is about 703, 351 and 703: lean on the
outside wells and ease off the one in the middle, which is everybody's
neighbor.

```lean
theorem home_is_not_cheap :
    ∑ i, rowBest i = ∑ i, rowSettled i ∧
      power rowRest rowA rowSettled = 498000000 / 1369 ∧
      power rowRest rowA rowBest = 494000000 / 1369 := by
```

The three lines of that claim say the two spreads deliver the same water,
what the settled one costs, and what the cheapest one costs. The difference
is 0.8% of the power in this made-up field. It is a worked example of the
gap, not a forecast for a real one. Holding the middle pump that low takes a
speed drive or a valve, and no pump reading only its own lift would choose
it.

## What this does not say

- **Nothing here is about a protocol.** `a_shout_is_enough` says any faithful
  relay will do. Why one way of getting the numbers into one place is less
  work than another is the essay's argument, and it is not a theorem.
- **The well model is the simple one.** Lift is a straight-line function of
  flow, and the table `A` holds still. Real drawdown keeps growing with time,
  and a well's own losses grow faster than its flow.
- **Some of it is still open.** That a settled state exists is proved for one
  well, not for many. That the field's distance from balance drains away is
  proved as an inequality, and the calculus that turns it into the decay
  itself is not written down.

## Check it yourself

The whole file is
[`docs/proofs/NoLabels.lean`](../../docs/proofs/NoLabels.lean), about 700
lines, written to be read top to bottom. It has no `sorry` (Lean's word for
"trust me") and adds no axioms of its own.

It was checked with Lean 4.37.0-rc2 and the matching
[Mathlib](https://leanprover-community.github.io/), the library its
mathematics comes from. With [Lean installed](https://lean-lang.org/install/):

```bash
lake +leanprover-community/mathlib4:lean-toolchain new nolabels math
cd nolabels
# put NoLabels.lean here
lake env lean NoLabels.lean
```

It prints some linter warnings about unused arguments and no errors, which
means every proof was accepted. Names in Mathlib drift between
versions, so a newer one may need a proof repaired. Repair the proof, never
the claim.
