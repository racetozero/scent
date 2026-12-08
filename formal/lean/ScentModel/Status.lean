/-!
# The outcome of a flow

`statusOf` is `scent_core::tracker::status_of`, field for field. The
differential test (`crates/scent-core/tests/lean_model.rs`) runs both on all
32,768 inputs; the theorems below then hold for the Rust function too.
-/

namespace Scent

inductive Unreach where
  | port | prohibited | host
  deriving DecidableEq, Repr

inductive Status where
  | connecting | open_ | closed | noReply | refused | rejected | unreachable | reset | failed
  deriving DecidableEq, Repr

/-- Attempts that did not get through. `failed` (socket polling could not tell
why) is not one of them. -/
def Status.blocked : Status → Bool
  | .noReply | .refused | .rejected | .unreachable | .reset => true
  | _ => false

def Status.allowed : Status → Bool
  | .open_ | .closed => true
  | _ => false

structure Observed where
  udp : Bool
  clientSyn : Bool
  synack : Bool
  clientData : Bool
  serverData : Bool
  rstClient : Bool
  rstServer : Bool
  finClient : Bool
  finServer : Bool
  icmp : Option Unreach
  retried : Bool
  serverPackets : Bool
  clientPackets : Bool
  late : Bool
  deriving DecidableEq, Repr

def icmpStatus : Unreach → Status
  | .port => .refused
  | .prohibited => .rejected
  | .host => .unreachable

/-- The server side said something: a SYN-ACK, data, or (for a flow joined
mid-stream) packets both ways. -/
def Observed.answered (o : Observed) : Bool :=
  o.synack || o.serverData || (!o.clientSyn && o.serverPackets && o.clientPackets)

def statusOf (o : Observed) : Status :=
  if o.udp then
    if o.serverPackets then .open_
    else match o.icmp with
      | some k => icmpStatus k
      | none => if o.late then .noReply else .connecting
  else if !o.answered then
    if o.rstServer then .refused
    else match o.icmp with
      | some k => icmpStatus k
      | none => if !o.clientSyn then .open_ else if o.late || o.retried then .noReply else .connecting
  else if (o.rstServer || o.finServer) && !o.serverData && o.clientData then .reset
  else if o.rstServer || o.rstClient || (o.finClient && o.finServer) then .closed
  else .open_

/-! ## Checking every input

`Observed` has 13 Boolean fields and one with 4 values: 32,768 inputs. The
kernel checks each property on all of them (`decide +kernel`: no extra axiom,
no compiled code trusted). `allObserved_sound` says the enumeration misses
none.
-/

def fb (f : Bool → Bool) : Bool := f false && f true

theorem fb_sound {f : Bool → Bool} (h : fb f = true) (b : Bool) : f b = true := by
  cases b <;> simp_all [fb]

def fo (f : Option Unreach → Bool) : Bool :=
  f none && f (some .port) && f (some .prohibited) && f (some .host)

theorem fo_sound {f : Option Unreach → Bool} (h : fo f = true) (i : Option Unreach) : f i = true := by
  rcases i with _ | k
  · simp_all [fo]
  · cases k <;> simp_all [fo]

def allObserved (p : Observed → Bool) : Bool :=
  fb fun udp => fb fun cs => fb fun sa => fb fun cd => fb fun sd => fb fun rc => fb fun rs =>
  fb fun fc => fb fun fs => fo fun ic => fb fun re => fb fun sp => fb fun cp => fb fun la =>
  p ⟨udp, cs, sa, cd, sd, rc, rs, fc, fs, ic, re, sp, cp, la⟩

theorem allObserved_sound {p : Observed → Bool} (h : allObserved p = true) (o : Observed) :
    p o = true := by
  have h1 := fb_sound h o.udp
  have h2 := fb_sound h1 o.clientSyn
  have h3 := fb_sound h2 o.synack
  have h4 := fb_sound h3 o.clientData
  have h5 := fb_sound h4 o.serverData
  have h6 := fb_sound h5 o.rstClient
  have h7 := fb_sound h6 o.rstServer
  have h8 := fb_sound h7 o.finClient
  have h9 := fb_sound h8 o.finServer
  have h10 := fo_sound h9 o.icmp
  have h11 := fb_sound h10 o.retried
  have h12 := fb_sound h11 o.serverPackets
  have h13 := fb_sound h12 o.clientPackets
  exact fb_sound h13 o.late

/-- A UDP flow that got any answer is open, whatever ICMP error came after
(the bug the first version had). -/
theorem udp_answer_is_final (o : Observed) (hu : o.udp = true) (ha : o.serverPackets = true) :
    statusOf o = .open_ := by
  simp [statusOf, hu, ha]

/-- An answered TCP flow is reported blocked only as `reset`: the connection
was cut after the client spoke and before the server said anything. -/
theorem tcp_answer_blocks_only_as_reset (o : Observed) (ht : o.udp = false)
    (ha : o.answered = true) (hb : (statusOf o).blocked = true) : statusOf o = .reset := by
  have := allObserved_sound (p := fun o =>
    !(!o.udp && o.answered && (statusOf o).blocked) || statusOf o == .reset) (by decide +kernel) o
  simp_all

/-- What `reset` means, exactly. -/
theorem reset_shape (o : Observed) (h : statusOf o = .reset) :
    o.udp = false ∧ o.answered = true ∧ o.clientData = true ∧ o.serverData = false ∧
      (o.rstServer = true ∨ o.finServer = true) := by
  have := allObserved_sound (p := fun o =>
    statusOf o != .reset ||
      (!o.udp && o.answered && o.clientData && !o.serverData && (o.rstServer || o.finServer)))
    (by decide +kernel) o
  simp_all

/-- A TCP refusal means nothing answered. -/
theorem refused_means_unanswered (o : Observed) (ht : o.udp = false) (h : statusOf o = .refused) :
    o.answered = false := by
  have := allObserved_sound (p := fun o =>
    !(!o.udp && statusOf o == .refused) || !o.answered) (by decide +kernel) o
  simp_all

/-- Time changes an outcome only from `connecting`: once the outcome is
anything else, the timeout passing does not change it. -/
theorem time_moves_only_connecting (o : Observed)
    (h : statusOf { o with late := false } ≠ .connecting) :
    statusOf { o with late := true } = statusOf { o with late := false } := by
  have := allObserved_sound (p := fun o =>
    statusOf { o with late := false } == .connecting ||
      statusOf { o with late := true } == statusOf { o with late := false }) (by decide +kernel) o
  simp_all

/-- A TCP flow is `connecting` only before its timeout, and only while
nothing decided it: no SYN-ACK, no server data, no refusal, no ICMP error, no
retried SYN. (A bare ACK from the server does not count as an answer, so
server packets alone do not end `connecting`.) -/
theorem tcp_connecting_means_waiting (o : Observed) (ht : o.udp = false)
    (h : statusOf o = .connecting) :
    o.late = false ∧ o.retried = false ∧ o.synack = false ∧ o.serverData = false ∧
      o.rstServer = false ∧ o.icmp = none := by
  have := allObserved_sound (p := fun o =>
    o.udp || statusOf o != .connecting ||
      (!o.late && !o.retried && !o.synack && !o.serverData && !o.rstServer && o.icmp == none))
    (by decide +kernel) o
  simp_all

/-- A UDP flow is `connecting` only before its timeout, with no answer and no
ICMP error. -/
theorem udp_connecting_means_waiting (o : Observed) (hu : o.udp = true)
    (h : statusOf o = .connecting) :
    o.late = false ∧ o.serverPackets = false ∧ o.icmp = none := by
  have := allObserved_sound (p := fun o =>
    !o.udp || statusOf o != .connecting || (!o.late && !o.serverPackets && o.icmp == none))
    (by decide +kernel) o
  simp_all

/-- No outcome is both blocked and allowed. -/
theorem blocked_xor_allowed (s : Status) : ¬ (s.blocked = true ∧ s.allowed = true) := by
  cases s <;> simp [Status.blocked, Status.allowed]

end Scent
