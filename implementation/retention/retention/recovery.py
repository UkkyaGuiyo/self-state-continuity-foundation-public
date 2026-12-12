"""Recovery mechanism for chained logs (contract 7.5).

Applies to the retention ledger and, by the same rules, the segment
registry (contract 8.1 incorporates 7.5). Four recovery paths:

  path 1: checkpoint behind the log (crash between log append and
          checkpoint update) -> regenerate the checkpoint.
  path 2: checkpoint missing, external anchor matches a prefix of the
          log -> regenerate the checkpoint from the log.
  path 3: checkpoint missing, no anchor -> regenerate only with an
          explicit human approval reference; the regenerated checkpoint
          does not claim identity with the lost one.
  path 4: incomplete tail fragment (crash during append) -> preserve
          the fragment as evidence, truncate it, regenerate the
          checkpoint. A checkpoint pointing into the fragment is Fail
          Closed (no recovery).

Every recovery is an event recorded in a separate append-only recovery
logbook. recovery_id (issued per event, never reused) is separated
from detection_fingerprint (a hash of the detected state): the same
fingerprint recurring later is a NEW event with a new recovery_id.
Physical stages (3: truncation, 4: checkpoint regeneration) are
bracketed by INTENT (with expected pre-state and target state) and
COMPLETED records, giving a resume window across crashes. A recovery
event is entity-complete when the target log holds its completion
record; it is closed only when the logbook holds RECOVERY_COMPLETED.
The two are never conflated (contract 7.5, R-23-B).

If the reuse conditions do not hold, the log is quarantined
(QuarantineError): no new recovery is started and nothing is appended.
"""
import os
from datetime import datetime, timezone

from .chained_log import ChainedLog
from .errors import FailClosedError, QuarantineError, SimulatedCrash
from .util import (assert_dir_boundary, canonical_json,
                   durable_write_bytes, format_utc, read_bytes,
                   sha256_hex)

PATH3_LIMITATION = (
    "チェックポイント消失のため台帳本体から再生成した。"
    "再生成後のチェックポイントは消失前のチェックポイントとの同一性を主張しない。"
)


def _system_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


class RecoveryManager:
    def __init__(self, log: ChainedLog, logbook: ChainedLog,
                 evidence_dir, *, anchor_store=None,
                 stage5_body_factory=None, name="log", time_source=None,
                 boundary_root=None):
        self.log = log
        self.logbook = logbook
        self.evidence_dir = os.fspath(evidence_dir)
        os.makedirs(self.evidence_dir, exist_ok=True)
        self.anchor_store = anchor_store
        self.name = name
        self.stage5_body_factory = stage5_body_factory or self._default_stage5_body
        # Injectable clock (audit 181-REPLY, report wording on
        # reproducibility): every timestamp this manager records goes
        # through _clock(). The default is the system clock; a source
        # that yields None also falls back to the system clock.
        self.time_source = time_source
        # Boundary root (audit 182-REPLY R-28-A): when the owning
        # store supplies its root, the evidence directory is verified
        # at construction and again before every evidence write, so
        # an evidence directory swapped for a symbolic link after
        # construction is refused. The target log and the logbook are
        # ChainedLogs and carry their own boundary verification when
        # constructed with the same root. Standalone recovery managers
        # (no owning store) leave this unset.
        self.boundary_root = (os.fspath(boundary_root)
                              if boundary_root is not None else None)
        if self.boundary_root is not None:
            assert_dir_boundary(self.boundary_root, self.evidence_dir)

    def _assert_evidence_boundary(self, file_name=None):
        """Re-verify the evidence directory boundary (R-28-A),
        optionally including the evidence file about to be written."""
        if self.boundary_root is None:
            return
        assert_dir_boundary(self.boundary_root, self.evidence_dir)
        if file_name is not None:
            assert_dir_boundary(
                self.boundary_root,
                os.path.join(self.evidence_dir, file_name))

    def _clock(self):
        if self.time_source is not None:
            t = self.time_source()
            if t is not None:
                return t
        return _system_now()

    # ----------------------------------------------------- stage 5 body
    def _default_stage5_body(self, event, det):
        return {
            "record_kind": "RECOVERY",
            "recovery_id": event["recovery_id"],
            "detection_fingerprint": event["detection_fingerprint"],
            "detection_state": event["detection_state"],
            "path": event["path"],
            "operations": event["operations"],
            "limitations": PATH3_LIMITATION if event["path"] == 3 else "NONE",
            "recovery_logbook_ref": os.path.basename(self.logbook.path),
            "executed_at_utc": event["started_at_utc"],
        }

    # --------------------------------------------------------- detect
    def detect(self, approval_ref=None):
        insp = self.log.inspect()
        det = {"inspection": insp, "path": None, "fingerprint": None,
               "classification": None, "snapshot": None, "basis": None,
               "first_unreflected": "NONE", "reason": None}
        if insp.checkpoint_status == "UNREADABLE":
            det["classification"] = "QUARANTINE"
            det["reason"] = "CHECKPOINT_UNREADABLE"
            return det
        if insp.chain_error is not None:
            det["classification"] = "QUARANTINE"
            det["reason"] = "CHAIN_BROKEN: " + insp.chain_error
            return det
        count = len(insp.complete_records)
        tip = insp.tip_hash
        snapshot = {"record_count": count, "tip_hash": tip}
        if insp.fragment is not None:
            if (insp.checkpoint_status == "PRESENT"
                    and insp.checkpoint_count > count):
                det["classification"] = "QUARANTINE"
                det["reason"] = "CHECKPOINT_POINTS_INTO_FRAGMENT"
                return det
            det.update(classification="RECOVERY", path=4, snapshot=snapshot,
                       reason="INCOMPLETE_TAIL_FRAGMENT")
            if insp.checkpoint_status == "PRESENT":
                det["basis"] = {"type": "CHECKPOINT",
                                "record_count": insp.checkpoint_count,
                                "tip_hash": insp.checkpoint_tip}
            else:
                det["basis"] = {"type": "NONE",
                                "note": "checkpoint absent at detection"}
            det["first_unreflected"] = {"fragment": insp.fragment}
            det["fingerprint"] = self._fingerprint(det)
            return det
        if insp.checkpoint_status == "PRESENT":
            if insp.checkpoint_count == count and insp.checkpoint_tip == tip:
                det.update(classification="OK", snapshot=snapshot,
                           reason="CONSISTENT")
                return det
            if insp.checkpoint_count < count:
                prefix_tip = (insp.complete_records[insp.checkpoint_count - 1]["record_hash"]
                              if insp.checkpoint_count else "0" * 64)
                if prefix_tip == insp.checkpoint_tip:
                    det.update(classification="RECOVERY", path=1,
                               snapshot=snapshot, reason="CHECKPOINT_BEHIND")
                    det["basis"] = {"type": "CHECKPOINT",
                                    "record_count": insp.checkpoint_count,
                                    "tip_hash": insp.checkpoint_tip,
                                    "checkpoint_sha256": insp.checkpoint_sha256}
                    det["first_unreflected"] = {
                        "seq": insp.checkpoint_count + 1,
                        "record_hash": insp.complete_records[insp.checkpoint_count]["record_hash"],
                    }
                    det["fingerprint"] = self._fingerprint(det)
                    return det
            det["classification"] = "QUARANTINE"
            det["reason"] = "CHECKPOINT_MISMATCH"
            return det
        # checkpoint missing
        if self.anchor_store is not None:
            try:
                self.anchor_store.verify()
            except FailClosedError:
                det["classification"] = "QUARANTINE"
                det["reason"] = "ANCHOR_STORE_INVALID"
                return det
            try:
                anchor = self.anchor_store.latest()
            except FailClosedError:
                anchor = None
            if anchor is not None:
                acount = anchor["ledger_record_count"]
                if acount <= count:
                    atip = (insp.complete_records[acount - 1]["record_hash"]
                            if acount else "0" * 64)
                    if atip == anchor["ledger_tip_hash"]:
                        det.update(classification="RECOVERY", path=2,
                                   snapshot=snapshot,
                                   reason="CHECKPOINT_MISSING_ANCHOR_MATCH")
                        det["basis"] = {"type": "EXTERNAL_ANCHOR",
                                        "anchor_seq": anchor["seq"],
                                        "ledger_record_count": acount,
                                        "ledger_tip_hash": anchor["ledger_tip_hash"]}
                        det["first_unreflected"] = (
                            {"seq": acount + 1,
                             "record_hash": insp.complete_records[acount]["record_hash"]}
                            if acount < count else "NONE")
                        det["fingerprint"] = self._fingerprint(det)
                        return det
                det["classification"] = "QUARANTINE"
                det["reason"] = "ANCHOR_MISMATCH"
                return det
        det.update(classification="RECOVERY", path=3, snapshot=snapshot,
                   reason="CHECKPOINT_MISSING_NO_ANCHOR")
        # Contract 7.5 (audit 179-REPLY R-27): on path 3 the human
        # approval reference's identifier is part of the fingerprint
        # material, so the same detected state under a different
        # approval reference is a different detection state and can
        # never reuse an event started under another reference.
        det["basis"] = {"type": "HUMAN_APPROVAL",
                        "approval_ref": approval_ref}
        det["fingerprint"] = self._fingerprint(det)
        return det

    @staticmethod
    def _fingerprint(det):
        material = {"detection_state": det["snapshot"], "basis": det["basis"],
                    "first_unreflected": det["first_unreflected"],
                    "reason": det["reason"]}
        return sha256_hex(canonical_json(material).encode("utf-8"))

    # ------------------------------------------------------ logbook
    def _events(self):
        records = self.logbook.read_all()
        events = {}
        order = []
        for rec in records:
            kind = rec.get("record_kind")
            rid = rec.get("recovery_id")
            if kind == "RECOVERY_STARTED":
                events[rid] = {"recovery_id": rid,
                               "detection_fingerprint": rec["detection_fingerprint"],
                               "detection_state": rec["detection_state"],
                               "path": rec["path"],
                               "started_at_utc": rec["started_at_utc"],
                               "basis": rec.get("basis"),
                               "first_unreflected": rec.get("first_unreflected"),
                               "approval_ref": rec.get("approval_ref"),
                               "intents": {}, "stage_completed": {},
                               "stage_done": {}, "completed": False,
                               "operations": []}
                order.append(rid)
            elif rid in events:
                ev = events[rid]
                if kind == "RECOVERY_STAGE_INTENT":
                    ev["intents"][rec["stage"]] = rec
                elif kind == "RECOVERY_STAGE_COMPLETED":
                    ev["stage_completed"][rec["stage"]] = rec
                elif kind == "RECOVERY_STAGE_DONE":
                    ev["stage_done"][rec["stage"]] = rec
                elif kind == "RECOVERY_COMPLETED":
                    ev["completed"] = True
        return [events[r] for r in order]

    def unfinished_events(self):
        return [e for e in self._events() if not e["completed"]]

    def count_unfinished(self):
        return len(self.unfinished_events())

    # ------------------------------------------------------ helpers
    def _stage5_record_present(self, recovery_id):
        insp = self.log.inspect()
        for rec in insp.complete_records:
            if rec.get("recovery_id") == recovery_id and \
                    rec.get("record_kind") in ("RECOVERY", "TRANSITION"):
                return rec
        return None

    def _prefix_tip(self, count):
        insp = self.log.inspect()
        if count == 0:
            return "0" * 64
        return insp.complete_records[count - 1]["record_hash"]

    def _explainable(self, ev, det):
        """Reuse condition 3: every difference between the event's
        detection state and the current physical state is explained by
        this event's own recorded stages."""
        insp = det["inspection"]
        snap = ev["detection_state"]
        if insp.chain_error is not None:
            return False, "chain broken"
        if insp.chain_ok_count < snap["record_count"]:
            return False, "chain shorter than the detection snapshot"
        if self._prefix_tip(snap["record_count"]) != snap["tip_hash"]:
            return False, "detection snapshot prefix changed"
        extra = insp.complete_records[snap["record_count"]:]
        stage5 = self._stage5_record_present(ev["recovery_id"])
        if stage5 is not None:
            if len(extra) != 1 or extra[0]["record_hash"] != stage5["record_hash"]:
                return False, "records beyond the snapshot are not exactly " \
                              "this event's completion record"
        elif extra:
            return False, "unexplained extra records beyond the snapshot"
        if insp.fragment is not None:
            if ev["path"] != 4:
                return False, "fragment present for a non-fragment event"
            frag0 = (ev.get("first_unreflected") or {}).get("fragment")
            if insp.fragment != frag0:
                return False, "fragment changed since detection"
        else:
            if ev["path"] == 4 and 3 not in ev["intents"] \
                    and 3 not in ev["stage_completed"]:
                return False, "fragment removed without an INTENT record"
        # Checkpoint differences must be explained by this event's own
        # stage 4 (INTENT target reached, stage completed) or stage 5.
        cp_now = ({"status": insp.checkpoint_status}
                  if insp.checkpoint_status != "PRESENT" else
                  {"status": "PRESENT", "record_count": insp.checkpoint_count,
                   "tip_hash": insp.checkpoint_tip})
        basis = ev.get("basis") or {}
        if basis.get("type") == "CHECKPOINT":
            cp_pre = {"status": "PRESENT",
                      "record_count": basis["record_count"],
                      "tip_hash": basis["tip_hash"]}
        elif basis.get("type") in ("EXTERNAL_ANCHOR", "HUMAN_APPROVAL"):
            cp_pre = {"status": "MISSING"}
        elif basis.get("type") == "NONE":
            cp_pre = {"status": "MISSING"}
        else:
            cp_pre = cp_now
        if cp_now != cp_pre:
            intent4 = ev["intents"].get(4)
            explained = (
                (intent4 is not None
                 and intent4["expected_target_state"] == cp_now)
                or 4 in ev["stage_completed"]
                or (stage5 is not None and cp_now == {
                    "status": "PRESENT",
                    "record_count": len(insp.complete_records),
                    "tip_hash": insp.tip_hash}))
            if not explained:
                return False, "checkpoint difference not explained by " \
                              "this event's recorded stages"
        return True, "explained"

    def _quarantine(self, reason, det=None, ev=None):
        detail = {"reason": reason, "log": self.name}
        if det is not None:
            detail["classification"] = det["classification"]
            detail["detection_reason"] = det["reason"]
        if ev is not None:
            detail["recovery_id"] = ev["recovery_id"]
        raise QuarantineError(f"recovery quarantined ({self.name}): {reason}",
                              detail)

    # -------------------------------------------------------- stages
    def _stage2_preserve_fragment(self, ev, det, crash_at=None):
        if 2 in ev["stage_done"]:
            return
        # R-28-A: the evidence write below is the one place this
        # manager writes outside a ChainedLog; verify the evidence
        # directory boundary first, and again for the target file
        # immediately before writing it.
        self._assert_evidence_boundary()
        insp = self.log.inspect()
        if insp.fragment is None:
            self._quarantine("fragment vanished before preservation", det, ev)
        data = read_bytes(self.log.path)
        frag_bytes = data[len(data) - insp.fragment["byte_length"]:]
        if sha256_hex(frag_bytes) != insp.fragment["sha256"]:
            self._quarantine("fragment content changed before preservation",
                             det, ev)
        fname = ev["recovery_id"] + ".fragment.bin"
        self._assert_evidence_boundary(fname)
        durable_write_bytes(os.path.join(self.evidence_dir, fname), frag_bytes)
        if crash_at == "stage2_after_evidence":
            raise SimulatedCrash("stage2_after_evidence")
        rec = self.logbook.append({
            "record_kind": "RECOVERY_STAGE_DONE", "stage": 2,
            "recovery_id": ev["recovery_id"],
            "detail": {"evidence_file": fname,
                       "byte_length": insp.fragment["byte_length"],
                       "sha256": insp.fragment["sha256"]},
            "recorded_at_utc": format_utc(self._clock()),
        })
        ev["stage_done"][2] = rec
        ev["operations"].append("FRAGMENT_PRESERVED")

    def _intent_stage(self, ev, stage, pre_state, target_state, action,
                      observe, crash_after_intent, crash_after_action):
        """Shared INTENT/COMPLETED bracket for physical stages 3 and 4.
        observe() returns the current physical state description."""
        if stage in ev["stage_completed"]:
            return
        if pre_state == target_state:
            # Degenerate bracket: the physical state already conforms
            # (e.g. path 4 where the checkpoint never fell behind the
            # complete prefix). No physical change occurred, so there
            # is nothing unexplained; record the bracket and close.
            if stage not in ev["intents"]:
                rec = self.logbook.append({
                    "record_kind": "RECOVERY_STAGE_INTENT", "stage": stage,
                    "recovery_id": ev["recovery_id"],
                    "expected_pre_state": pre_state,
                    "expected_target_state": target_state,
                    "recorded_at_utc": format_utc(self._clock()),
                })
                ev["intents"][stage] = rec
            if observe() != target_state:
                self._quarantine(
                    f"stage {stage} state drifted from the conforming "
                    "state recorded in its INTENT", ev=ev)
            rec = self.logbook.append({
                "record_kind": "RECOVERY_STAGE_COMPLETED", "stage": stage,
                "recovery_id": ev["recovery_id"],
                "observed_state": observe(),
                "recorded_at_utc": format_utc(self._clock()),
            })
            ev["stage_completed"][stage] = rec
            return
        intent = ev["intents"].get(stage)
        if intent is not None:
            if intent["expected_pre_state"] != pre_state \
                    or intent["expected_target_state"] != target_state:
                self._quarantine(
                    f"stage {stage} INTENT does not match the recorded plan",
                    ev=ev)
            current = observe()
            if current == target_state:
                pass  # physical action already reflected; just close it
            elif current == pre_state:
                action()
            else:
                self._quarantine(
                    f"stage {stage} state is neither the INTENT pre-state "
                    "nor its target state", ev=ev)
        else:
            current = observe()
            if current == target_state:
                self._quarantine(
                    f"stage {stage} target state observed without an "
                    "INTENT record", ev=ev)
            if current != pre_state:
                self._quarantine(
                    f"stage {stage} current state differs from the "
                    "expected pre-state", ev=ev)
            rec = self.logbook.append({
                "record_kind": "RECOVERY_STAGE_INTENT", "stage": stage,
                "recovery_id": ev["recovery_id"],
                "expected_pre_state": pre_state,
                "expected_target_state": target_state,
                "recorded_at_utc": format_utc(self._clock()),
            })
            ev["intents"][stage] = rec
            if crash_after_intent:
                raise SimulatedCrash(crash_after_intent)
            action()
        if crash_after_action:
            raise SimulatedCrash(crash_after_action)
        rec = self.logbook.append({
            "record_kind": "RECOVERY_STAGE_COMPLETED", "stage": stage,
            "recovery_id": ev["recovery_id"],
            "observed_state": observe(),
            "recorded_at_utc": format_utc(self._clock()),
        })
        ev["stage_completed"][stage] = rec

    def _stage3_truncate(self, ev, det, crash_at=None):
        snap = ev["detection_state"]
        frag = (ev.get("first_unreflected") or {}).get("fragment")
        pre = {"complete_record_count": snap["record_count"],
               "tip_hash": snap["tip_hash"], "fragment": frag}
        target = {"complete_record_count": snap["record_count"],
                  "tip_hash": snap["tip_hash"], "fragment": "ABSENT"}

        def observe():
            insp = self.log.inspect()
            return {"complete_record_count": len(insp.complete_records),
                    "tip_hash": insp.tip_hash,
                    "fragment": insp.fragment if insp.fragment else "ABSENT"}

        self._intent_stage(
            ev, 3, pre, target,
            action=lambda: self.log.truncate_to(snap["record_count"]),
            observe=observe,
            crash_after_intent="stage3_after_intent" if crash_at == "stage3_after_intent" else None,
            crash_after_action="stage3_after_truncate" if crash_at == "stage3_after_truncate" else None)
        ev["operations"].append("FRAGMENT_TRUNCATED")

    def _cp_state(self):
        insp = self.log.inspect()
        if insp.checkpoint_status != "PRESENT":
            return {"status": insp.checkpoint_status}
        return {"status": "PRESENT", "record_count": insp.checkpoint_count,
                "tip_hash": insp.checkpoint_tip}

    def _stage4_regenerate_cp(self, ev, det, crash_at=None):
        # Independent processing condition (b): checkpoint
        # regeneration runs only while exactly one unfinished recovery
        # event exists in the logbook and it is this event.
        unfinished = self.unfinished_events()
        if len(unfinished) != 1 or unfinished[0]["recovery_id"] != ev["recovery_id"]:
            self._quarantine(
                "condition (b) violated: checkpoint regeneration requires "
                "exactly one unfinished event, this one", det, ev)
        snap = ev["detection_state"]
        pre = ev["cp_pre_state"]
        target = {"status": "PRESENT", "record_count": snap["record_count"],
                  "tip_hash": snap["tip_hash"]}
        self._intent_stage(
            ev, 4, pre, target,
            action=lambda: self.log.regenerate_checkpoint(),
            observe=self._cp_state,
            crash_after_intent="stage4_after_intent" if crash_at == "stage4_after_intent" else None,
            crash_after_action="stage4_after_cp" if crash_at == "stage4_after_cp" else None)
        ev["operations"].append("CHECKPOINT_REGENERATED")

    def _stage5_append_record(self, ev, crash_at=None):
        if 5 in ev["stage_done"]:
            return
        if self._stage5_record_present(ev["recovery_id"]) is None:
            body = self.stage5_body_factory(ev, None)
            self.log.append(body)
            if crash_at == "after_stage5":
                raise SimulatedCrash("after_stage5")
        rec = self.logbook.append({
            "record_kind": "RECOVERY_STAGE_DONE", "stage": 5,
            "recovery_id": ev["recovery_id"],
            "detail": {"appended_to": os.path.basename(self.log.path)},
            "recorded_at_utc": format_utc(self._clock()),
        })
        ev["stage_done"][5] = rec
        ev["operations"].append("RECOVERY_RECORD_APPENDED")

    def _run_stages(self, ev, det, crash_at=None):
        if ev["path"] == 4:
            self._stage2_preserve_fragment(ev, det, crash_at)
            self._stage3_truncate(ev, det, crash_at)
        self._stage4_regenerate_cp(ev, det, crash_at)
        self._stage5_append_record(ev, crash_at)
        self.logbook.append({
            "record_kind": "RECOVERY_COMPLETED",
            "recovery_id": ev["recovery_id"],
            "completed_at_utc": format_utc(self._clock()),
            "entity_complete": True,
        })
        ev["completed"] = True

    # --------------------------------------------------------- entry
    def recover(self, approval_ref=None, _crash_at=None):
        """Run detection and, when needed, recovery. Returns a report
        dict. Raises QuarantineError (Fail Closed) whenever the state
        cannot be recovered under the contract rules."""
        try:
            self.logbook.verify()
        except FailClosedError as exc:
            self._quarantine(f"recovery logbook invalid: {exc}")
        det = self.detect(approval_ref)
        if det["classification"] == "QUARANTINE":
            self._quarantine(det["reason"], det)
        unfinished = self.unfinished_events()
        if len(unfinished) > 1:
            self._quarantine("multiple unfinished recovery events", det)
        if det["classification"] == "OK":
            if not unfinished:
                return {"status": "OK", "recovery_id": None}
            ev = unfinished[0]
            # Healthy log with an unfinished event: resume its closing
            # stages (the physical stages are already reflected).
            self._resume(ev, det, _crash_at)
            return {"status": "RESUMED_AND_COMPLETED",
                    "recovery_id": ev["recovery_id"]}
        # classification == RECOVERY
        if unfinished:
            ev = unfinished[0]
            if ev["detection_fingerprint"] == det["fingerprint"]:
                ok, why = self._explainable(ev, det)
                if not ok:
                    self._quarantine(
                        f"reuse conditions not met: {why}", det, ev)
                self._resume(ev, det, _crash_at)
                return {"status": "RESUMED_AND_COMPLETED",
                        "recovery_id": ev["recovery_id"]}
            # Different fingerprint: branch 5. The old event may be
            # dealt with first when (i) its detection snapshot still
            # verifies as a chain prefix, and either its entity
            # completion is already in the log, or resuming it is
            # compatible with the current state (its remaining stages
            # address exactly the current defect).
            insp = det["inspection"]
            snap = ev["detection_state"]
            prefix_ok = (insp.chain_error is None
                         and insp.chain_ok_count >= snap["record_count"]
                         and self._prefix_tip(snap["record_count"]) == snap["tip_hash"])
            if not prefix_ok:
                self._quarantine(
                    "an unfinished event with a different fingerprint "
                    "exists and its detection state no longer verifies",
                    det, ev)
            if self._stage5_record_present(ev["recovery_id"]) is not None:
                self.logbook.append({
                    "record_kind": "RECOVERY_COMPLETED",
                    "recovery_id": ev["recovery_id"],
                    "completed_at_utc": format_utc(self._clock()),
                    "entity_complete": True,
                    "closed_by": "BRANCH5_NEW_DETECTION",
                })
                det = self.detect(approval_ref)
                if det["classification"] == "OK":
                    return {"status": "COMPLETED_EXISTING",
                            "recovery_id": ev["recovery_id"]}
                if det["classification"] == "QUARANTINE":
                    self._quarantine(det["reason"], det)
                return self._start_and_run(det, approval_ref, _crash_at)
            current_state = {"record_count": len(insp.complete_records),
                             "tip_hash": insp.tip_hash}
            if insp.fragment is None:
                fragment_ok = (ev["path"] != 4 or 3 in ev["intents"]
                               or 3 in ev["stage_completed"])
            else:
                fragment_ok = (ev["path"] == 4 and insp.fragment
                               == (ev.get("first_unreflected") or {}).get("fragment"))
            if current_state == snap and fragment_ok:
                self._resume(ev, det, _crash_at)
                det = self.detect(approval_ref)
                if det["classification"] == "OK":
                    return {"status": "RESUMED_AND_COMPLETED",
                            "recovery_id": ev["recovery_id"]}
                if det["classification"] == "QUARANTINE":
                    self._quarantine(det["reason"], det)
                return self._start_and_run(det, approval_ref, _crash_at)
            self._quarantine(
                "an unfinished event with a different fingerprint "
                "exists and its completion cannot be verified", det, ev)
        return self._start_and_run(det, approval_ref, _crash_at)

    def _resume(self, ev, det, crash_at):
        # Rebuild the event's working fields from its start record.
        ev.setdefault("operations", [])
        starts = [r for r in self.logbook.read_all()
                  if r.get("record_kind") == "RECOVERY_STARTED"
                  and r.get("recovery_id") == ev["recovery_id"]]
        start = starts[0]
        ev["first_unreflected"] = start.get("first_unreflected")
        ev["cp_pre_state"] = self._cp_pre_state_for(ev, det)
        self._run_stages(ev, det, crash_at)

    def _cp_pre_state_for(self, ev, det):
        insp = det["inspection"]
        if ev["path"] == 4 and insp.checkpoint_status != "PRESENT":
            return {"status": insp.checkpoint_status}
        basis = ev.get("basis") or {}
        if basis.get("type") == "CHECKPOINT":
            return {"status": "PRESENT",
                    "record_count": basis["record_count"],
                    "tip_hash": basis["tip_hash"]}
        if basis.get("type") == "EXTERNAL_ANCHOR":
            return {"status": "MISSING"}
        if basis.get("type") == "HUMAN_APPROVAL":
            return {"status": "MISSING"}
        return {"status": insp.checkpoint_status}

    def _start_and_run(self, det, approval_ref, crash_at):
        if det["path"] == 3 and not approval_ref:
            self._quarantine(
                "path 3 (checkpoint lost, no anchor) requires an explicit "
                "human approval reference", det)
        events = self._events()
        prior = None
        for e in events:
            if e["detection_fingerprint"] == det["fingerprint"] and e["completed"]:
                prior = e["recovery_id"]
        recovery_id = f"REC-{self.logbook.next_seq():06d}"
        started = format_utc(self._clock())
        start = self.logbook.append({
            "record_kind": "RECOVERY_STARTED",
            "recovery_id": recovery_id,
            "detection_fingerprint": det["fingerprint"],
            "detection_state": det["snapshot"],
            "path": det["path"],
            "basis": det["basis"],
            "first_unreflected": det["first_unreflected"],
            "reason": det["reason"],
            "prior_recovery_id": prior if prior else "NONE",
            "approval_ref": approval_ref if approval_ref else "NONE",
            "target_log": os.path.basename(self.log.path),
            "started_at_utc": started,
        })
        if crash_at == "after_start":
            raise SimulatedCrash("after_start")
        ev = {"recovery_id": recovery_id,
              "detection_fingerprint": det["fingerprint"],
              "detection_state": det["snapshot"], "path": det["path"],
              "started_at_utc": started, "basis": det["basis"],
              "approval_ref": approval_ref,
              "first_unreflected": det["first_unreflected"],
              "intents": {}, "stage_completed": {}, "stage_done": {},
              "completed": False, "operations": [],
              "cp_pre_state": self._cp_pre_state_for(
                  {"path": det["path"], "basis": det["basis"]}, det)}
        self._run_stages(ev, det, crash_at)
        return {"status": "RECOVERED", "recovery_id": recovery_id,
                "path": det["path"]}

    def ensure_healthy(self, approval_ref=None):
        """Startup gate: recover what is recoverable, fail closed on
        anything else (contract 7.5 preamble)."""
        result = self.recover(approval_ref=approval_ref)
        self.log.verify()
        return result
