import Lean

open Lean

-- The checked boundary is the repository and its verified directory descriptor.
-- PostgreSQL/driver commit and row locking, unlink/fsync, and crypto operations
-- have their usual semantics. No concurrent maintenance/repopulation of that
-- volume, physical media erasure, backup coverage, or remote key removal is modeled.
private inductive FileEntry where
  | staged | main

private inductive VolumeStep where
  | unlink (entry : FileEntry)
  | sync

private structure Entries where
  main : Bool
  staged : Bool

private structure VolumeState where
  live : Entries
  durable : Entries

private def volumeStep (s : VolumeState) : VolumeStep → VolumeState
  | .unlink .staged => { s with live.staged := false }
  | .unlink .main => { s with live.main := false }
  | .sync => { s with durable := s.live }

private def absent (s : VolumeState) : Prop :=
  s.live.main = false ∧ s.live.staged = false ∧ s.durable.main = false ∧ s.durable.staged = false

private inductive ReadStep where
  | rejectShredded | rejectIntent | loadMain

private inductive ReadResult where
  | shredded | pending | missingKey | mayDecrypt

private def readPath (shredded intent main : Bool) : List ReadStep → ReadResult
  | [] => .mayDecrypt
  | .rejectShredded :: rest => if shredded then .shredded else readPath shredded intent main rest
  | .rejectIntent :: rest => if intent then .pending else readPath shredded intent main rest
  | .loadMain :: rest => if main then readPath shredded intent main rest else .missingKey

private inductive RequestStep where
  | insertAudit | updateIntent

private inductive CompletionStep where
  | destroyKey | redact | insertAudit

private inductive Surface where
  | ownerVault | audit | outbox | valuation
  deriving DecidableEq

-- SQL facts are evaluated for the same row and the transaction-local principal;
-- the source bridge checks the NOT NULL columns used as Boolean predicates.
private structure GuardFacts where
  oldIntent : Bool
  bindingChanged : Bool
  intentChanged : Bool
  matchingRequestAudit : Bool
  completionChanged : Bool
  oldCompletion : Bool
  privacyOfficer : Bool
  redacted : Bool

-- ERASURE_RUNTIME_DECLARATIONS

private structure ErasureState (Price : Type) where
  intent : Bool
  shredded : Bool
  volume : VolumeState
  volumeAtRedaction : Option VolumeState := none
  price : Price

private def requestStep (s : ErasureState Price) : RequestStep → ErasureState Price
  | .insertAudit => s
  | .updateIntent => { s with intent := true }

private def commitRequest (s : ErasureState Price) : ErasureState Price :=
  if s.intent then s else runtimeRequest.foldl requestStep s

private def completionStep (s : ErasureState Price) : CompletionStep → ErasureState Price
  | .destroyKey => { s with volume := runtimeVolume.foldl volumeStep s.volume }
  | .redact => { s with shredded := true, volumeAtRedaction := some s.volume }
  | .insertAudit => s

private def commitCompletion (s : ErasureState Price) : ErasureState Price :=
  runtimeCompletion.foldl completionStep s

-- Uncommitted SQL effects are invisible, but a failed filesystem step can leave
-- any prefix of the local deletion. The durable request must still block reads.
private def rollbackCompletion (s : ErasureState Price) (leftover : VolumeState) : ErasureState Price :=
  { s with volume := leftover }

private def readParcel (s : ErasureState Price) : ReadResult :=
  readPath s.shredded s.intent s.volume.live.main runtimeRead

private def localErasureCertified (s : ErasureState Price) : Prop :=
  (∃ atRedaction, s.volumeAtRedaction = some atRedaction ∧ absent atRedaction) ∧ absent s.volume

theorem runtime_erasure_refines_contract (s : ErasureState Price) (filesOnFailure : VolumeState)
    (eligible : s.shredded = false) :
    let pending := commitRequest s
    let rolledBack := rollbackCompletion pending filesOnFailure
    let erased := commitCompletion pending
    pending.intent = true ∧ pending.shredded = false ∧ pending.volume = s.volume ∧
    readParcel pending = .pending ∧ readParcel rolledBack = .pending ∧
    erased.intent = true ∧ erased.shredded = true ∧ localErasureCertified erased ∧
    readParcel erased = .shredded ∧ readPath false false false runtimeRead = .missingKey ∧
    pending.price = s.price ∧ rolledBack.price = s.price ∧ erased.price = s.price ∧
    Surface.valuation ∉ runtimeWrites ∧
    (∀ f : GuardFacts, f.oldIntent = true → f.bindingChanged = true → runtimeGuard f = false) ∧
    (∀ f : GuardFacts, f.intentChanged = true → f.matchingRequestAudit = false → runtimeGuard f = false) ∧
    (∀ f : GuardFacts, f.completionChanged = true →
      (f.oldCompletion = true ∨ f.oldIntent = false ∨ f.privacyOfficer = false ∨ f.redacted = false) →
      runtimeGuard f = false) ∧
    (∀ lot owner, runtimeMasked false true lot owner = ("[ERASURE-PENDING]", "[ERASURE-PENDING]") ∧
      runtimeMasked true true lot owner = ("[CRYPTO-SHREDDED]", "[CRYPTO-SHREDDED]")) := by
  have immutable : ∀ f : GuardFacts, f.oldIntent = true → f.bindingChanged = true → runtimeGuard f = false := by
    intro f hi hc
    simp [runtimeGuard, hi, hc]
  have audited : ∀ f : GuardFacts, f.intentChanged = true → f.matchingRequestAudit = false →
      runtimeGuard f = false := by
    intro f hi ha
    simp [runtimeGuard, hi, ha]
  have valid : ∀ f : GuardFacts, f.completionChanged = true →
      (f.oldCompletion = true ∨ f.oldIntent = false ∨ f.privacyOfficer = false ∨ f.redacted = false) →
      runtimeGuard f = false := by
    rintro f hc (hbad | hbad | hbad | hbad) <;> simp [runtimeGuard, hc, hbad]
  cases h : s.intent <;>
    simp [commitRequest, commitCompletion, rollbackCompletion, requestStep, completionStep, volumeStep,
      localErasureCertified, absent, readParcel, readPath, eligible, h,
      runtimeRequest, runtimeCompletion, runtimeVolume, runtimeRead, runtimeWrites, runtimeMasked]
  all_goals try exact ⟨immutable, audited, valid⟩

run_cmd do
  let proof := `runtime_erasure_refines_contract
  match (← getEnv).find? proof with
  | some (.thmInfo _) => pure ()
  | _ => throwError "Missing compiled erasure theorem {proof}"
  let axioms ← collectAxioms proof
  for dependency in axioms do
    unless dependency == `propext || dependency == `Quot.sound do
      throwError "Erasure proof depends on an unapproved axiom: {dependency}"
  IO.println (Json.mkObj [(proof.toString, toJson (axioms.map Name.toString))]).compress
