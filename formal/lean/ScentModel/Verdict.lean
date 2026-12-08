import ScentModel.Status

/-!
# The verdict of a destination

`verdictOf` is `scent_core::store::verdict_of`, and `headlineOf` is
`headline_of`; the differential test compares them on every count vector with
counts 0, 1 and 2.

The main result: the verdict of merged attempts is the `join` of the verdicts,
and `join` is commutative and associative. So the verdict does not depend on
the order in which attempts (from several connections, pods or captures) are
added up.
-/


namespace Scent

/-- Attempts by outcome, in `Status` order. -/
structure Counts where
  connecting : Nat
  open_ : Nat
  closed : Nat
  noReply : Nat
  refused : Nat
  rejected : Nat
  unreachable : Nat
  reset : Nat
  failed : Nat
  deriving DecidableEq, Repr

instance : Add Counts where
  add a b := ⟨a.connecting + b.connecting, a.open_ + b.open_, a.closed + b.closed,
    a.noReply + b.noReply, a.refused + b.refused, a.rejected + b.rejected,
    a.unreachable + b.unreachable, a.reset + b.reset, a.failed + b.failed⟩

def Counts.allowed (c : Counts) : Nat := c.open_ + c.closed

def Counts.blocked (c : Counts) : Nat := c.noReply + c.refused + c.rejected + c.unreachable + c.reset

inductive Verdict where
  | allowed | blocked | partly | unknown | pending
  deriving DecidableEq, Repr

def verdictOf (c : Counts) : Verdict :=
  if c.allowed > 0 then (if c.blocked > 0 then .partly else .allowed)
  else if c.blocked > 0 then .blocked
  else if c.failed > 0 then .unknown
  else .pending

/-- Merging two destinations' verdicts. -/
def join : Verdict → Verdict → Verdict
  | .pending, v => v
  | v, .pending => v
  | .unknown, v => v
  | v, .unknown => v
  | .partly, _ => .partly
  | _, .partly => .partly
  | .allowed, .allowed => .allowed
  | .blocked, .blocked => .blocked
  | .allowed, .blocked => .partly
  | .blocked, .allowed => .partly

theorem join_comm (a b : Verdict) : join a b = join b a := by
  cases a <;> cases b <;> rfl

theorem join_assoc (a b c : Verdict) : join (join a b) c = join a (join b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem join_pending (v : Verdict) : join .pending v = v := by
  cases v <;> rfl

/-- The verdict of merged attempts is the join of the verdicts. -/
theorem verdict_add (a b : Counts) : verdictOf (a + b) = join (verdictOf a) (verdictOf b) := by
  have h1 : (a + b).allowed = a.allowed + b.allowed := by
    show (a.open_ + b.open_) + (a.closed + b.closed) = (a.open_ + a.closed) + (b.open_ + b.closed)
    omega
  have h2 : (a + b).blocked = a.blocked + b.blocked := by
    show (a.noReply + b.noReply) + (a.refused + b.refused) + (a.rejected + b.rejected) +
        (a.unreachable + b.unreachable) + (a.reset + b.reset) =
      (a.noReply + a.refused + a.rejected + a.unreachable + a.reset) +
        (b.noReply + b.refused + b.rejected + b.unreachable + b.reset)
    omega
  have h3 : (a + b).failed = a.failed + b.failed := rfl
  simp only [verdictOf, h1, h2, h3]
  by_cases ha : a.allowed > 0 <;> by_cases hb : a.blocked > 0 <;> by_cases hc : a.failed > 0 <;>
    by_cases hd : b.allowed > 0 <;> by_cases he : b.blocked > 0 <;> by_cases hf : b.failed > 0 <;>
    simp only [ha, hb, hc, hd, he, hf, ite_true, ite_false, join, Nat.add_pos_iff_pos_or_pos, true_or,
      or_true, or_self] <;> omega

/-- A blocked destination had no attempt that got through. -/
theorem blocked_means_nothing_through (c : Counts) (h : verdictOf c = .blocked) :
    c.open_ = 0 ∧ c.closed = 0 := by
  unfold verdictOf Counts.allowed at h
  by_cases ha : c.open_ + c.closed > 0
  · by_cases hb : c.blocked > 0 <;> simp [ha, hb] at h
  · omega

/-- `unknown` (only polling failures) never hides a blocked attempt. -/
theorem unknown_has_nothing_blocked (c : Counts) (h : verdictOf c = .unknown) :
    c.blocked = 0 ∧ c.allowed = 0 ∧ c.failed > 0 := by
  unfold verdictOf at h
  by_cases ha : c.allowed > 0
  · by_cases hb : c.blocked > 0 <;> simp [ha, hb] at h
  · by_cases hb : c.blocked > 0
    · simp [ha, hb] at h
    · by_cases hc : c.failed > 0
      · omega
      · simp [ha, hb, hc] at h

/-- The headline status: the worst blocked outcome, or for an allowed or
pending destination the best one. -/
def headlineOf (c : Counts) (v : Verdict) : Status :=
  let order : List (Status × Nat) :=
    [(.rejected, c.rejected), (.reset, c.reset), (.refused, c.refused),
     (.unreachable, c.unreachable), (.noReply, c.noReply), (.failed, c.failed),
     (.open_, c.open_), (.closed, c.closed), (.connecting, c.connecting)]
  let from_ := match v with
    | .allowed | .pending => order.drop 6
    | _ => order
  match from_.find? (fun p => p.2 > 0) with
  | some p => p.1
  | none => .connecting

end Scent
