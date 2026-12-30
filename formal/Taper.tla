------------------------------- MODULE Taper -------------------------------
(* Lineage-epoch model of TAPER.                                             *)
(* Domains form a tree. Domain 1 is the stage root of the first stage.       *)
(* Every node owns an epoch cell. A node stores the epochs of its ancestors. *)
(* Guard constants switch off one check at a time (mutation analysis).       *)
EXTENDS Naturals, FiniteSets

CONSTANTS Dom,          \* domain identifiers, e.g. 1..3
          Eff,          \* protected effects
          Stage,        \* stage names 1..n
          Policy,       \* Policy[s] \subseteq Eff
          MaxEpoch,
          GAtten, GScope, GEpoch, GLineage, GTeardown, GStage, GAtomic,
          GShare, GOneRoot, GClean

VARIABLES live,         \* set of created domains
          parent, grant, stamp, epoch, stageOf, stage,
          running,      \* domains with a live process tree
          pending,      \* requests that passed the check and await commit
          planted,      \* pairs (origin, effect) reachable through hard links or passed descriptors
          bad           \* history flags: violated properties observed at commits

vars == <<live, parent, grant, stamp, epoch, stageOf, stage, running, pending, planted, bad>>
None == 0

RECURSIVE Anc(_, _)
Anc(p, d) == IF d = None THEN {} ELSE {d} \cup Anc(p, p[d])

(* Stage root of stage s is encoded by the cell stageOf[d] = stage.          *)
Valid(d) ==
  /\ d \in live
  /\ GStage => stageOf[d] = stage
  /\ GEpoch => \A a \in (IF GLineage THEN Anc(parent, d) ELSE {d}) : epoch[a] = stamp[d][a]

(* Ground truth, independent of the guards *)
Truth(d) == stageOf[d] = stage /\ \A a \in Anc(parent, d) : epoch[a] = stamp[d][a]

Init ==
  /\ live = {1} /\ stage = 1
  /\ parent  = [d \in Dom |-> None]
  /\ grant   = [d \in Dom |-> IF d = 1 THEN Policy[1] ELSE {}]
  /\ stamp   = [d \in Dom |-> [a \in Dom |-> 0]]
  /\ epoch   = [d \in Dom |-> 0]
  /\ stageOf = [d \in Dom |-> 1]
  /\ running = {1} /\ pending = {} /\ planted = {} /\ bad = {}

Spawn(p, c, req) ==
  /\ Valid(p) /\ c \in Dom \ live
  /\ LET g == IF GAtten THEN grant[p] \cap req ELSE req IN
     /\ grant' = [grant EXCEPT ![c] = g]
     /\ live' = live \cup {c} /\ running' = running \cup {c}
     /\ parent' = [parent EXCEPT ![c] = p]
     /\ stageOf' = [stageOf EXCEPT ![c] = stageOf[p]]
     /\ stamp' = [stamp EXCEPT ![c] = [a \in Dom |-> epoch[a]]]
  /\ UNCHANGED <<epoch, stage, pending, planted, bad>>

NewRoot(c) ==            \* the supervisor opens a root domain in the current stage
  /\ c \in Dom \ live
  /\ GOneRoot => \A a \in live : parent[a] = None => ~Truth(a)
  /\ planted' = IF GClean THEN {} ELSE planted        \* separation of hidden aliases
  /\ grant' = [grant EXCEPT ![c] = Policy[stage]]
  /\ live' = live \cup {c} /\ running' = running \cup {c}
  /\ stageOf' = [stageOf EXCEPT ![c] = stage]
  /\ stamp' = [stamp EXCEPT ![c] = [a \in Dom |-> epoch[a]]]
  /\ UNCHANGED <<parent, epoch, stage, pending, bad>>

Plant(a, e) ==           \* a worker leaves an alias or passes a descriptor to other domains
  /\ a \in running /\ e \in grant[a] /\ (GShare => parent[a] = None)
  /\ planted' = planted \cup {<<a, e>>}
  /\ UNCHANGED <<live, parent, grant, stamp, epoch, stageOf, stage, running, pending, bad>>

Record(d, e) ==
  bad' = bad \cup (IF e \notin grant[d] THEN {"scope"} ELSE {})
             \cup (IF e \notin Policy[stageOf[d]] THEN {"root"} ELSE {})
             \cup (IF ~Truth(d) THEN {"stale"} ELSE {})

Commit(d, e) ==          \* atomic check and commit (requests may come from dead trees: queued work)
  /\ GAtomic /\ d \in live /\ Valid(d) /\ (GScope => e \in grant[d])
  /\ Record(d, e)
  /\ UNCHANGED <<live, parent, grant, stamp, epoch, stageOf, stage, running, pending, planted>>

Check(d, e) ==           \* split variant: a check now, a commit later
  /\ ~GAtomic /\ d \in live /\ Valid(d) /\ (GScope => e \in grant[d])
  /\ pending' = pending \cup {<<d, e>>}
  /\ UNCHANGED <<live, parent, grant, stamp, epoch, stageOf, stage, running, planted, bad>>

Late(d, e) ==
  /\ <<d, e>> \in pending /\ pending' = pending \ {<<d, e>>}
  /\ Record(d, e)
  /\ UNCHANGED <<live, parent, grant, stamp, epoch, stageOf, stage, running, planted>>

(* Revocation and confirmed teardown form one supervisor call.               *)
Stale(ep, st) == {d \in live : stageOf[d] # st \/ \E a \in Anc(parent, d) : ep[a] # stamp[d][a]}

Revoke(d) ==
  /\ d \in live /\ epoch[d] < MaxEpoch
  /\ epoch' = [epoch EXCEPT ![d] = @ + 1]
  /\ running' = IF GTeardown THEN running \ Stale(epoch', stage) ELSE running
  /\ UNCHANGED <<live, parent, grant, stamp, stageOf, stage, pending, planted, bad>>

Advance ==
  /\ stage + 1 \in Stage /\ stage' = stage + 1
  /\ running' = IF GTeardown THEN running \ Stale(epoch, stage') ELSE running
  /\ UNCHANGED <<live, parent, grant, stamp, epoch, stageOf, pending, planted, bad>>

Next == \/ \E p, c \in Dom, r \in SUBSET Eff : Spawn(p, c, r)
        \/ \E c \in Dom : NewRoot(c)
        \/ \E d \in Dom, e \in Eff : Commit(d, e) \/ Check(d, e) \/ Late(d, e)
        \/ \E d \in Dom : Revoke(d)
        \/ \E d \in Dom, e \in Eff : Plant(d, e)
        \/ Advance
Spec == Init /\ [][Next]_vars

I1 == \A d \in live : /\ grant[d] \subseteq Policy[stageOf[d]]
                      /\ parent[d] # None => grant[d] \subseteq grant[parent[d]]
I2 == "scope" \notin bad /\ "root" \notin bad
I3 == "stale" \notin bad
I4 == \A d \in running : Truth(d)     \* no process tree of a stale domain survives
I5 == running # {} => \A x \in planted : Truth(x[1])   \* authority of a stale domain is unreachable for running ones
=============================================================================
