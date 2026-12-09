import Mathlib

/-!
# The switch with no labels

The proofs behind the essay, in the essay's order. Read the comments straight
through and they tell the story. Read the theorems and they check it.

  1. The basement       One hidden switch, and you are flipping a coin.
  2. The crystal        Where the cross term comes from.
  3. The well field     What interference costs, right now, across n wells,
                        and why no one well can learn it.
  4. The push back      The pumps and the aquifer argue. Who wins? And a
                        three-well field where the winner isn't the cheapest.

## Checking it yourself

Checked with Lean 4.37.0-rc2 and Mathlib `v4.37.0-rc2`. There is no `sorry`
and no new `axiom`; `#print axioms` on any theorem here lists only Lean's
standard three (`propext`, `Classical.choice`, `Quot.sound`).

    lake +leanprover-community/mathlib4:lean-toolchain new nolabels math
    cd nolabels
    # put this file here
    lake env lean NoLabels.lean

Lemma names drift between Mathlib versions, so a newer Mathlib may need a
proof repaired. Repair the proof, never the statement.

## What this does not say

Nothing here is about a protocol. `a_shout_is_enough` says any faithful relay
will do: signed records, a tool call, a database row. The math says *what* has
to meet in one place. *How* it gets there is an engineering question, and the
essay answers it as one.
-/

open Matrix

namespace NoLabels

/-! # 1. The basement

You're standing at the top of the basement stairs. The door is locked. There is
a switch beside you and another one below, and either of them flips the light.

Write 0 for down and 1 for up, and do arithmetic in `ZMod 2`, where 1 + 1 = 0.
Adding there is the exclusive or, so the essay's L = T ⊕ B is just a sum. And
nothing about a sum says there have to be two. Let there be as many switches as
you like, on as many landings, all wired to the one bulb.
-/

section Basement

variable {ι : Type*} [Fintype ι] [DecidableEq ι]

/-- The light: every switch, exclusive-or'd together. 1 is on. -/
def light (s : ι → ZMod 2) : ZMod 2 := ∑ i, s i

/-- With two switches, this is the basement in the essay. -/
theorem two_switches (t b : ZMod 2) : light ![t, b] = t + b := by
  simp [light]

/-- And the light is on exactly when they disagree. -/
theorem on_when_they_disagree (t b : ZMod 2) : light ![t, b] = 1 ↔ t ≠ b := by
  rw [two_switches]
  revert t b
  decide

/-- Somebody flips switch `k`. -/
def toggle (k : ι) (s : ι → ZMod 2) : ι → ZMod 2 :=
  fun i => s i + if i = k then 1 else 0

/-- This is why a three-way switch has no ON printed on it. Flip any one of
them, wherever the rest are, and the light changes. -/
theorem toggle_flips (k : ι) (s : ι → ZMod 2) :
    light (toggle k s) = light s + 1 := by
  simp [light, toggle, Finset.sum_add_distrib]

theorem bit_twice : ∀ x y : ZMod 2, x + y + y = x := by decide

omit [Fintype ι] in
/-- Flip it twice and nothing happened. -/
theorem toggle_toggle (k : ι) (s : ι → ZMod 2) : toggle k (toggle k s) = s := by
  funext i
  exact bit_twice (s i) _

/-! ## Everything but one

Now be generous. You are told every switch in the house except one, switch `k`.
You may think as long as you like and guess however you like. The only rule is
that your guess can't depend on the switch you can't see.
-/

/-- A guess that can't see switch `k`: flipping it doesn't change the guess. -/
def Blind (k : ι) (guess : (ι → ZMod 2) → ZMod 2) : Prop :=
  ∀ s, guess (toggle k s) = guess s

theorem bit_iff : ∀ x y : ZMod 2, x = y ↔ x ≠ y + 1 := by decide

/-- Here is the whole trick. Take any arrangement of the house, and the same
house with the hidden switch the other way. You guess the same in both. The
light is different. So you are right in exactly one of the two.

Notice what this does not assume. The switches you can see may be biased,
correlated, or nailed in place. Only the hidden one has to be a fair coin,
and independent of the ones you see. (If it copied one of them, you'd be
seeing it after all.) -/
theorem right_in_one_wrong_in_the_other {k : ι} {guess : (ι → ZMod 2) → ZMod 2}
    (blind : Blind k guess) (s : ι → ZMod 2) :
    guess s = light s ↔ guess (toggle k s) ≠ light (toggle k s) := by
  rw [blind s, toggle_flips]
  exact bit_iff _ _

/-- Pair up the houses that way, and the guess is wrong as often as it's right. -/
theorem as_often_wrong_as_right {k : ι} {guess : (ι → ZMod 2) → ZMod 2}
    (blind : Blind k guess) :
    (Finset.univ.filter (fun s : ι → ZMod 2 => guess s = light s)).card
      = (Finset.univ.filter (fun s : ι → ZMod 2 => guess s ≠ light s)).card := by
  apply Finset.card_bij (fun s _ => toggle k s)
  · intro s hs
    rw [Finset.mem_filter] at hs ⊢
    exact ⟨Finset.mem_univ _, (right_in_one_wrong_in_the_other blind s).mp hs.2⟩
  · intro s _ t _ h
    have h' : toggle k s = toggle k t := h
    have h'' := congrArg (toggle k) h'
    rwa [toggle_toggle, toggle_toggle] at h''
  · intro t ht
    refine ⟨toggle k t, ?_, toggle_toggle k t⟩
    rw [Finset.mem_filter] at ht ⊢
    refine ⟨Finset.mem_univ _, ?_⟩
    rw [right_in_one_wrong_in_the_other blind (toggle k t), toggle_toggle]
    exact ht.2

/-- **You cannot beat a coin flip until you know every last switch.**

With n switches there are 2ⁿ possible houses. Miss one switch, any one, and
every guess there could ever be gets exactly half of them right. Not at most
half. Exactly. Ninety-nine switches out of a hundred are worth the same as none. -/
theorem coin_flip_until_you_know_them_all {k : ι}
    {guess : (ι → ZMod 2) → ZMod 2} (blind : Blind k guess) :
    2 * (Finset.univ.filter (fun s : ι → ZMod 2 => guess s = light s)).card
      = 2 ^ Fintype.card ι := by
  have even := as_often_wrong_as_right blind
  have total := Finset.sum_filter_add_sum_filter_not
    (Finset.univ : Finset (ι → ZMod 2)) (fun s => guess s = light s) (fun _ => 1)
  simp only [← Finset.card_eq_sum_ones] at total
  have houses : (Finset.univ : Finset (ι → ZMod 2)).card = 2 ^ Fintype.card ι := by
    simp [ZMod.card]
  rw [houses] at total
  simp only [ne_eq] at even
  omega

omit [Fintype ι] in
/-- "Use a smarter model." Very well. Read every switch but `k` with any sensor,
turn it into evidence of any kind, and hand that to any model anyone will ever
train. It is still `Blind`, so the theorem above already has its number.

This is the data processing inequality in work clothes. -/
theorem a_smarter_model_is_still_blind {Evidence : Type*} (k : ι)
    (sensor : ({i : ι // i ≠ k} → ZMod 2) → Evidence) (model : Evidence → ZMod 2) :
    Blind k (fun s => model (sensor (fun i => s i.val))) := by
  intro s
  have same : (fun i : {i : ι // i ≠ k} => toggle k s i) = fun i => s i.val := by
    funext i
    simp [toggle, i.property]
  exact congrArg (fun v => model (sensor v)) same

omit [DecidableEq ι] in
/-- Then somebody in the basement shouts, "Mine's down!"

If every switch posts its position, and what's posted reads back as what was
meant, anyone who hears them all knows the light. The door is still locked.

Nothing here says how the posting is done. It could be signed records, a tool
call, a database row, or a good pair of lungs. The theorem doesn't care, and
neither does the essay: the argument for FastATP is about plumbing, not about
this. -/
theorem a_shout_is_enough {Msg : Type*} (post : ZMod 2 → Msg) (read : Msg → ZMod 2)
    (faithful : ∀ x, read (post x) = x) (s : ι → ZMod 2) :
    ∑ i, read (post (s i)) = light s := by
  simp [light, faithful]

end Basement

/-! # 2. The crystal

Cross two flashlight beams and nothing happens. Send them through the right
crystal, which answers to the square of the light, and something is left over
that belongs to neither beam.
-/

/-- The cross term. Keep an eye on it. It's about to show up on a power bill. -/
theorem crystal (a b : ℝ) : (a + b) ^ 2 = a ^ 2 + b ^ 2 + 2 * a * b := by ring

/-! # 3. The well field

Every foot costs money. Pump a well and the water around it drops, for that
well and for its neighbors, and the lower the water, the more it costs to lift
the next gallon.

There are as many wells as you like, and every flow may be different.

  * `Q i`    the flow at well `i`
  * `r i`    the lift at well `i` with nothing pumping
  * `A i j`  how much one unit of flow at well `j` adds to the lift at well `i`

The diagonal of `A` is each well drawing down itself. Off the diagonal is
everybody's business.

What this assumes: pumping has been steady a while, and drawdowns add. That is
a good model of a confined aquifer. In a thin unconfined one the water-bearing
layer itself gets thinner as you pump, and the `A i j` stop being constants.
-/

noncomputable section Wells

variable {ι : Type*} [Fintype ι] [DecidableEq ι]
variable (r : ι → ℝ) (A : Matrix ι ι ℝ)

/-- The lift at every well. This part is perfectly linear: lift = r + A Q. -/
def liftOf (Q : ι → ℝ) : ι → ℝ := r + A *ᵥ Q

/-- Power is flow times lift, summed over the field: P = Q · (r + A Q).
(Multiply by your units and pump efficiency to get kilowatts.) The lift already
has everybody's flow in it, so this part is not linear at all. -/
def power (Q : ι → ℝ) : ℝ := Q ⬝ᵥ liftOf r A Q

/-- Each plan lifting through the other plan's drawdown. -/
def cross (Q P : ι → ℝ) : ℝ := Q ⬝ᵥ (A *ᵥ P) + P ⬝ᵥ (A *ᵥ Q)

omit [DecidableEq ι] in
/-- The drawdowns add, and the bill multiplies. Run two pumping plans together
and you pay for each alone, plus the crystal's cross term. -/
theorem power_add (Q P : ι → ℝ) :
    power r A (Q + P) = power r A Q + power r A P + cross A Q P := by
  simp only [power, liftOf, cross, Matrix.mulVec_add, add_dotProduct, dotProduct_add]
  ring

omit [DecidableEq ι] in
theorem power_zero : power r A 0 = 0 := by simp [power]

/-- Only well `i` running, at flow `q`. -/
def justWell (i : ι) (q : ℝ) : ι → ℝ := fun k => if k = i then q else 0

/-- For two wells, the cross term is the product of their flows. It's on both
their bills, and neither of their meters can find it. -/
theorem cross_wells (i j : ι) (q p : ℝ) :
    cross A (justWell i q) (justWell j p) = (A i j + A j i) * q * p := by
  simp [cross, justWell, dotProduct, Matrix.mulVec]
  ring

/-! ## A friendlier basement, and its limits

In the basement, missing one switch cost you everything. The aquifer is kinder.
A pump that's off interferes with nobody, and what you lose by not seeing a well
is only the terms that well is in.
-/

omit [DecidableEq ι] in
/-- If one side is off, there's no interference. You know that much for free. -/
theorem off_settles_it (P : ι → ℝ) : cross A 0 P = 0 := by simp [cross]

omit [DecidableEq ι] in
/-- Kinder still: there are no three-well surprises. Know every pair and you
know the field. The basement hides until the last switch. The aquifer only ever
hides things two at a time. -/
theorem no_three_well_surprises (Q P R : ι → ℝ) :
    power r A (Q + P + R)
      = power r A (Q + P) + power r A (Q + R) + power r A (P + R)
        - power r A Q - power r A P - power r A R := by
  have h1 := power_add r A (Q + P) R
  have h2 := power_add r A Q R
  have h3 := power_add r A P R
  have h4 : cross A (Q + P) R = cross A Q R + cross A P R := by
    simp only [cross, Matrix.mulVec_add, add_dotProduct, dotProduct_add]
    ring
  linarith

/-- But not *that* kind. Let every well report anything it likes about its own
flow, through any function, however clever, and add up the reports. -/
def meters (f : ι → ℝ → ℝ) (Q : ι → ℝ) : ℝ := ∑ i, f i (Q i)

/-- A pile of separate reports has no cross term in it. -/
theorem meters_add (f : ι → ℝ → ℝ) {i j : ι} (hij : i ≠ j) (q p : ℝ) :
    meters f (justWell i q + justWell j p) + meters f 0
      = meters f (justWell i q) + meters f (justWell j p) := by
  unfold meters
  rw [← Finset.sum_add_distrib, ← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro k _
  by_cases hk : k = i
  · subst hk
    simp [justWell, hij]
  · simp only [justWell, Pi.add_apply, Pi.zero_apply, hk, ite_false, zero_add]
    ring

/-- So it has to be wrong. Take any two wells. If the reports come within `ε` of
the true power with both off, either one on, and both on, the cross term can't
be more than `4 ε`. Turned around: in one of those four cases, looking at wells
one at a time misses by at least a quarter of the interference. -/
theorem one_at_a_time_misses (f : ι → ℝ → ℝ) {i j : ι} (hij : i ≠ j) (q p ε : ℝ)
    (off : |power r A 0 - meters f 0| ≤ ε)
    (onlyI : |power r A (justWell i q) - meters f (justWell i q)| ≤ ε)
    (onlyJ : |power r A (justWell j p) - meters f (justWell j p)| ≤ ε)
    (both : |power r A (justWell i q + justWell j p)
              - meters f (justWell i q + justWell j p)| ≤ ε) :
    |(A i j + A j i) * q * p| ≤ 4 * ε := by
  have m := meters_add f hij q p
  have c := power_add r A (justWell i q) (justWell j p)
  rw [cross_wells] at c
  have z := power_zero r A
  obtain ⟨o1, o2⟩ := abs_le.mp off
  obtain ⟨i1, i2⟩ := abs_le.mp onlyI
  obtain ⟨j1, j2⟩ := abs_le.mp onlyJ
  obtain ⟨b1, b2⟩ := abs_le.mp both
  apply abs_le.mpr
  constructor <;> linarith

/-! ## You can't learn it one well at a time, either

Everything above assumed somebody already knew `A`. Nobody hands it to you. It
has to be learned from history, and here the basement comes back.
-/

/-- A well's own records can't teach you how hard its neighbor pushes on it.

Halve the coupling `A i j`, double the neighbor's flow at every moment, and well
`i` reports the same flow and the same lift, forever. Its whole history fits
both worlds. To learn `A i j` you have to put well `i`'s lift beside well `j`'s
flow, the same minute, in one place. -/
theorem a_well_cannot_learn_its_neighbor {T : Type*} {i j : ι} (hij : i ≠ j)
    (hA : A i j ≠ 0) (Q : T → ι → ℝ) :
    ∃ (A' : Matrix ι ι ℝ) (Q' : T → ι → ℝ), A' i j ≠ A i j ∧
      ∀ t, Q' t i = Q t i ∧ liftOf r A' (Q' t) i = liftOf r A (Q t) i := by
  refine ⟨Matrix.of fun a b => if a = i ∧ b = j then A i j / 2 else A a b,
    fun t => Function.update (Q t) j (2 * Q t j), ?_, fun t => ⟨?_, ?_⟩⟩
  · simp only [Matrix.of_apply, and_self, ite_true]
    intro h
    exact hA (by linarith)
  · simp [Function.update, hij]
  · simp only [liftOf, Pi.add_apply, Matrix.mulVec, dotProduct, Matrix.of_apply]
    congr 1
    apply Finset.sum_congr rfl
    intro b _
    by_cases hb : b = j
    · subst hb; simp; ring
    · simp [hb, Function.update]

/-! ## What is interference costing me right now?

Every well has just committed its flow and its lift. Compare the lift each one
has with the lift it would have if it were alone at the same flow. The
difference is what the others did to it. Multiply by its flow, add it all up,
and that's the bill.

    others = A Q - diag(A) Q
    interference = Q · others
-/

/-- The lift each well would have, at this flow, with no neighbors. -/
def alone (Q : ι → ℝ) : ι → ℝ := fun i => r i + A i i * Q i

/-- The cost of interference, this minute. -/
def interference (Q : ι → ℝ) : ℝ := Q ⬝ᵥ (liftOf r A Q - alone r A Q)

/-- The extra lift at a well is exactly what the *other* wells caused. -/
theorem the_others_did_it (Q : ι → ℝ) (i : ι) :
    (liftOf r A Q - alone r A Q) i = ∑ j ∈ Finset.univ.erase i, A i j * Q j := by
  have h : A i i * Q i + ∑ j ∈ Finset.univ.erase i, A i j * Q j = ∑ j, A i j * Q j :=
    Finset.add_sum_erase _ (fun j => A i j * Q j) (Finset.mem_univ i)
  simp only [Pi.sub_apply, liftOf, alone, Pi.add_apply, Matrix.mulVec, dotProduct]
  linarith

omit [DecidableEq ι] in
/-- The bill splits clean in two: what the wells would cost as strangers, plus
what they cost as neighbors. -/
theorem the_bill_splits (Q : ι → ℝ) :
    power r A Q = Q ⬝ᵥ alone r A Q + interference r A Q := by
  simp only [power, interference, dotProduct_sub]
  ring

/-! ## Same water, less power

The town still needs its water. Hold the total fixed and ask only how to spread
it. The question to ask each well is what its *next* gallon costs:

    price = lift + Aᵀ Q

The first part is the well's own lift, which it can measure. The second is the
extra lift that gallon adds to all the water already being pumped, here and
everywhere else. That part it can't know alone. That part is the light.
-/

/-- What the next gallon costs at each well. -/
def price (Q : ι → ℝ) : ι → ℝ := liftOf r A Q + Aᵀ *ᵥ Q

omit [DecidableEq ι] in
theorem swap (Q d : ι → ℝ) : d ⬝ᵥ (Aᵀ *ᵥ Q) = Q ⬝ᵥ (A *ᵥ d) := by
  rw [Matrix.mulVec_transpose, Matrix.dotProduct_mulVec]
  exact dotProduct_comm _ _

omit [DecidableEq ι] in
/-- Change the plan by `d`, and the bill changes by `d` at today's prices, plus
the drawdown `d` makes for itself. Exactly, not approximately. -/
theorem change_the_plan (Q d : ι → ℝ) :
    power r A (Q + d) = power r A Q + d ⬝ᵥ price r A Q + d ⬝ᵥ (A *ᵥ d) := by
  have t := swap A Q d
  simp only [power, liftOf, price, Matrix.mulVec_add, add_dotProduct, dotProduct_add]
  linarith

omit [DecidableEq ι] in
/-- Shift flow from the expensive wells to the cheap ones by this rule, and the
town gets precisely the water it got before. -/
theorem same_water [Nonempty ι] (Q p : ι → ℝ) (step : ℝ) :
    ∑ i, (Q i - step * (p i - (∑ j, p j) / Fintype.card ι)) = ∑ i, Q i := by
  have hc : (Fintype.card ι : ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  have hm : (Fintype.card ι : ℝ) * ((∑ j, p j) / Fintype.card ι) = ∑ j, p j := by
    field_simp
  have z : ∑ i, (p i - (∑ j, p j) / Fintype.card ι) = 0 := by
    rw [Finset.sum_sub_distrib, Finset.sum_const, Finset.card_univ, nsmul_eq_mul, hm]
    ring
  rw [Finset.sum_sub_distrib, ← Finset.mul_sum, z]
  ring

omit [DecidableEq ι] in
/-- When do you stop? When the next gallon costs the same everywhere. From
there, any other way to deliver the same water costs extra, and this is exactly
how much: what your spread wastes is the drawdown of your distance from it. -/
theorem what_a_bad_spread_wastes (Q d : ι → ℝ) (c : ℝ)
    (samePrice : ∀ i, price r A Q i = c) (sameWater : ∑ i, d i = 0) :
    power r A (Q + d) = power r A Q + d ⬝ᵥ (A *ᵥ d) := by
  have hz : d ⬝ᵥ price r A Q = 0 := by
    have h : d ⬝ᵥ price r A Q = (∑ i, d i) * c := by
      simp only [dotProduct, samePrice, Finset.sum_mul]
    rw [h, sameWater, zero_mul]
  rw [change_the_plan, hz]
  ring

omit [DecidableEq ι] in
/-- And so nothing beats it. (`A` should not hand out free lunches: no plan that
only moves water around may have negative drawdown. Pump limits are ignored; a
well pinned at its limit needs its own rule.) -/
theorem same_price_is_best (Q Q' : ι → ℝ) (c : ℝ)
    (samePrice : ∀ i, price r A Q i = c)
    (noFreeLunch : ∀ d : ι → ℝ, ∑ i, d i = 0 → 0 ≤ d ⬝ᵥ (A *ᵥ d))
    (sameWater : ∑ i, Q' i = ∑ i, Q i) :
    power r A Q ≤ power r A Q' := by
  obtain ⟨d, rfl⟩ : ∃ d, Q' = Q + d := ⟨Q' - Q, by simp⟩
  have hd : ∑ i, d i = 0 := by simpa [Finset.sum_add_distrib] using sameWater
  rw [what_a_bad_spread_wastes r A Q d c samePrice hd]
  linarith [noFreeLunch d hd]

/-! # 4. The push back

So far the flows sat still and let us do arithmetic on them. Real pumps don't.
A pump pushing higher pushes less; that's its curve. So:

  too much interference, the water drops, the lift grows, the flow falls;
  the aquifer recovers, the lift shrinks, the flow picks up;
  the water drops again...

Does it ever stop?

Give each well a pump curve `f i`, flow as a function of lift, and ask only that
more lift never means more flow. The field is *settled* when every pump is
delivering exactly the flow that makes the lift that makes that flow.
-/

/-- Everybody's flow agrees with everybody's lift. -/
def Settled (f : ι → ℝ → ℝ) (Q : ι → ℝ) : Prop := ∀ i, Q i = f i (liftOf r A Q i)

/-- A pump curve runs downhill: lift and flow never move the same way. -/
theorem downhill {g : ℝ → ℝ} (hg : Antitone g) (x y : ℝ) :
    (x - y) * (g x - g y) ≤ 0 := by
  rcases le_total x y with h | h
  · nlinarith [mul_nonneg (sub_nonneg.2 h) (sub_nonneg.2 (hg h))]
  · nlinarith [mul_nonneg (sub_nonneg.2 h) (sub_nonneg.2 (hg h))]

variable {r A}

omit [DecidableEq ι] in
/-- **The field is always being pulled home.**

An aquifer doesn't react to the flow this instant. It reacts to the flow it has
felt lately; call that `w`, so the lift is `r + A w`. The pumps answer with
`f (lift)`, and `w` drifts toward that answer:

    dw/dt = θ (f(r + A w) - w)

Measure the distance from home by V = d · A d, with d = w - home. (V is a true
distance only when `A` is symmetric and positive definite. The theorem assumes
neither; the reading of it as a distance does.) When `A` is
symmetric, dV/dt is 2θ times the left side below. The theorem says that is never
more than -2θ V, for any number of wells and any downhill pump curves. That is
the inequality that makes the distance drain away at least exponentially; the
calculus that turns it into the decay itself is an open question below. The
quarrel between the pumps and the aquifer only makes it drain faster.

It's a spring with a lot of molasses, not a pendulum. -/
theorem pulled_home {f : ι → ℝ → ℝ} (curves : ∀ i, Antitone (f i))
    {home : ι → ℝ} (hhome : Settled r A f home) (w : ι → ℝ) :
    (A *ᵥ (w - home)) ⬝ᵥ (fun i => f i (liftOf r A w i) - w i)
      ≤ -((w - home) ⬝ᵥ (A *ᵥ (w - home))) := by
  have hl : ∀ i, (A *ᵥ (w - home)) i = liftOf r A w i - liftOf r A home i := by
    intro i
    simp [liftOf, Matrix.mulVec_sub]
  have key : (A *ᵥ (w - home)) ⬝ᵥ (fun i => f i (liftOf r A w i) - w i)
        + (w - home) ⬝ᵥ (A *ᵥ (w - home))
      = ∑ i, (liftOf r A w i - liftOf r A home i)
            * (f i (liftOf r A w i) - f i (liftOf r A home i)) := by
    simp only [dotProduct, ← Finset.sum_add_distrib]
    apply Finset.sum_congr rfl
    intro i _
    rw [hl i, Pi.sub_apply, ← hhome i]
    ring
  have neg : ∑ i, (liftOf r A w i - liftOf r A home i)
      * (f i (liftOf r A w i) - f i (liftOf r A home i)) ≤ 0 :=
    Finset.sum_nonpos (fun i _ => downhill (curves i) _ _)
  linarith

omit [DecidableEq ι] in
/-- There is only one home. However many wells, whatever their pumps, the field
can't settle in two different places, as long as every pumping plan costs some
drawdown (`A` is positive definite). -/
theorem only_one_home {f : ι → ℝ → ℝ} (curves : ∀ i, Antitone (f i))
    (posDef : ∀ d : ι → ℝ, d ≠ 0 → 0 < d ⬝ᵥ (A *ᵥ d))
    {Q P : ι → ℝ} (hQ : Settled r A f Q) (hP : Settled r A f P) : Q = P := by
  by_contra h
  have hpos := posDef (Q - P) (sub_ne_zero.2 h)
  have p := pulled_home curves hP Q
  have z : (fun i => f i (liftOf r A Q i) - Q i) = 0 := by
    funext i
    exact sub_eq_zero.2 (hQ i).symm
  rw [z, dotProduct_zero] at p
  linarith

/-- And there is a home to go to. For one well, with any continuous pump curve:
at zero flow the pump wants to push more, at full flow it wants to push less, so
somewhere between, it's content. (For n wells, see the open questions.) -/
theorem there_is_a_home (g : ℝ → ℝ) (hc : Continuous g) (hg : Antitone g)
    (rest a : ℝ) (ha : 0 ≤ a) (h0 : 0 ≤ g rest) :
    ∃ q, 0 ≤ q ∧ q = g (rest + a * q) := by
  have cont : ContinuousOn (fun q => g (rest + a * q) - q) (Set.Icc 0 (g rest)) := by
    apply Continuous.continuousOn
    fun_prop
  have low : g (rest + a * g rest) - g rest ≤ 0 := by
    have up : rest ≤ rest + a * g rest := by nlinarith [mul_nonneg ha h0]
    linarith [hg up]
  have high : 0 ≤ g (rest + a * 0) - 0 := by simpa using h0
  obtain ⟨q, hq, hz⟩ := intermediate_value_Icc' h0 cont ⟨low, high⟩
  have hz' : g (rest + a * q) - q = 0 := hz
  exact ⟨q, hq.1, by linarith⟩

/-! ## So where did the back-and-forth go?

Down, up, down, up: that picture is real, but it comes from taking turns. Take
one well with a straight pump curve, flow = c - m · lift, and let `θ` be how far
things get toward their new answer before anybody looks again. At θ = 1 the
aquifer responds completely, then the pump responds completely, and so on. At
small θ everybody moves a little, all the time, which is how water behaves.

The number that matters is the loop gain m·a: how much flow you lose per foot of
lift, times how many feet of lift you get per unit of flow.
-/

/-- One turn. -/
def turn (θ c m rest a x : ℝ) : ℝ := x + θ * ((c - m * (rest + a * x)) - x)

/-- Every turn multiplies the distance from home by the same number. -/
theorem every_turn {θ c m rest a home : ℝ} (hh : home = c - m * (rest + a * home))
    (k : ℕ) (x : ℝ) :
    (turn θ c m rest a)^[k] x - home = (1 - θ * (1 + m * a)) ^ k * (x - home) := by
  have once : ∀ y, turn θ c m rest a y - home = (1 - θ * (1 + m * a)) * (y - home) := by
    intro y
    unfold turn
    linear_combination (-θ) * hh
  induction k with
  | zero => simp
  | succ k ih =>
    rw [Function.iterate_succ_apply', once, ih, pow_succ]
    ring

/-- Taking full turns, that number is -(m·a), and the minus sign is the seesaw:
above, below, above, below. Gain under one, it dies out. Over one, it grows until
the straight-line pump curve stops being true. -/
theorem seesaw {c m rest a home : ℝ} (hh : home = c - m * (rest + a * home))
    (k : ℕ) (x : ℝ) :
    (turn 1 c m rest a)^[k] x - home = (-(m * a)) ^ k * (x - home) := by
  have e : (1 : ℝ) - 1 * (1 + m * a) = -(m * a) := by ring
  rw [every_turn hh, e]

/-- Moving gently, there's no seesaw at all. Start above home and you never dip
below it. You just glide in. -/
theorem no_overshoot {θ c m rest a home x : ℝ}
    (hh : home = c - m * (rest + a * home))
    (gentle : θ * (1 + m * a) ≤ 1) (above : home ≤ x) (k : ℕ) :
    home ≤ (turn θ c m rest a)^[k] x := by
  have e := every_turn (θ := θ) hh k x
  have p : 0 ≤ (1 - θ * (1 + m * a)) ^ k * (x - home) :=
    mul_nonneg (pow_nonneg (by linarith) k) (by linarith)
  linarith

/-- And as long as that number is smaller than one, you do get home. -/
theorem gets_home {θ c m rest a home : ℝ} (hh : home = c - m * (rest + a * home))
    (small : |1 - θ * (1 + m * a)| < 1) (x : ℝ) :
    Filter.Tendsto (fun k => (turn θ c m rest a)^[k] x - home) Filter.atTop (nhds 0) := by
  have t := (tendsto_pow_atTop_nhds_zero_of_abs_lt_one small).mul_const (x - home)
  rw [zero_mul] at t
  exact t.congr (fun k => (every_turn hh k x).symm)

/-! ## Home isn't cheap

Here's the part worth the trip. Left alone, the field settles. Nothing says it
settles anywhere good.

Each pump answers to its own lift. The cheapest spread answers to `price`, which
is the lift *plus* what each gallon does to everybody's lift. The pumps never see
that second part. So the field finds its balance the way the fellow at the top
of the stairs guesses about the light: with one switch.

Somebody has to hear them all.

Here is a field where you can watch it happen. Three identical wells in a row,
100 ft to water at rest. Each well draws itself down 0.1 ft per gpm, its
neighbor 0.05, and the far well 0.025. Every pump makes 1000 gpm at no lift and
loses 2 gpm per foot.
-/

/-- Three wells in a row: the middle one is everybody's neighbor. -/
def rowA : Matrix (Fin 3) (Fin 3) ℝ :=
  !![1/10, 1/20, 1/40;
     1/20, 1/10, 1/20;
     1/40, 1/20, 1/10]

/-- 100 ft to water with nothing pumping. -/
def rowRest : Fin 3 → ℝ := fun _ => 100

/-- A straight pump curve: 1000 gpm at no lift, 2 gpm fewer per foot. -/
def rowPump : Fin 3 → ℝ → ℝ := fun _ lift => 1000 - 2 * lift

/-- Where the field settles on its own: about 595, 568 and 595 gpm. -/
def rowSettled : Fin 3 → ℝ := ![22000/37, 21000/37, 22000/37]

/-- The cheapest way to pump the same water: about 703, 351 and 703 gpm. -/
def rowBest : Fin 3 → ℝ := ![26000/37, 13000/37, 26000/37]

theorem row_pumps_run_downhill : ∀ i, Antitone (rowPump i) := by
  intro i x y h
  simp only [rowPump]
  linarith

/-- Left alone, the field settles at `rowSettled`: every pump is making
exactly the flow its own lift asks for. -/
theorem row_settles : Settled rowRest rowA rowPump rowSettled := by
  intro i
  fin_cases i <;>
    simp [rowSettled, rowPump, liftOf, rowRest, rowA] <;> norm_num

theorem row_has_no_free_lunch :
    ∀ d : Fin 3 → ℝ, ∑ i, d i = 0 → 0 ≤ d ⬝ᵥ (rowA *ᵥ d) := by
  intro d _
  simp [rowA, dotProduct, Matrix.mulVec, Fin.sum_univ_three]
  nlinarith [sq_nonneg (d 0 + d 1), sq_nonneg (d 1 + d 2), sq_nonneg (d 0 + d 2),
    sq_nonneg (d 0), sq_nonneg (d 1), sq_nonneg (d 2)]

/-- At `rowBest` the next gallon costs the same at every well, so by
`same_price_is_best` nothing that pumps the same water beats it. -/
theorem row_best_is_best (Q' : Fin 3 → ℝ) (sameWater : ∑ i, Q' i = ∑ i, rowBest i) :
    power rowRest rowA rowBest ≤ power rowRest rowA Q' := by
  apply same_price_is_best rowRest rowA rowBest Q' (11500/37) _ row_has_no_free_lunch sameWater
  intro i
  fin_cases i <;>
    simp [price, rowBest, liftOf, rowRest, rowA] <;> norm_num

/-- **Home isn't cheap.** The settled field and the cheapest one deliver the
same water, and the settled field costs 498 for every 494 the cheapest costs
(the theorem has both over the same 1369): 0.8% more, every minute, with
nothing broken and every pump doing its honest best.

The cheapest plan holds the middle well well below where its own curve would
put it, so its pump needs a speed drive (or a valve) to get there. No pump
reading only its own lift would choose it. -/
theorem home_is_not_cheap :
    ∑ i, rowBest i = ∑ i, rowSettled i ∧
      power rowRest rowA rowSettled = 498000000 / 1369 ∧
      power rowRest rowA rowBest = 494000000 / 1369 := by
  refine ⟨?_, ?_, ?_⟩ <;>
    simp [rowBest, rowSettled, power, liftOf, rowRest, rowA, dotProduct,
      Fin.sum_univ_three] <;> norm_num

/-! ## Open questions

  * `there_is_a_home` for n wells. Every flow is trapped between zero and what
    its pump does at rest, so Brouwer's fixed point theorem would do it, if your
    Mathlib has it. Banach's (`ContractingWith`) needs a gentle enough θ.
  * Turn `pulled_home` into the decay it describes: differentiate V along
    dw/dt = θ (f(r + A w) - w) and finish with Grönwall.
  * Theis drawdown never stops growing, so a real `A` is a kernel in time, not
    a matrix. The same algebra goes through with convolutions; nobody has
    written it down here yet.
  * Real aquifers remember on many clocks at once, not one `θ`.
-/

end Wells

end NoLabels
