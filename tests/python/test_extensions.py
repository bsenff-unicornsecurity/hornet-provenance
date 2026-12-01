"""
Tests for the registered extensions of CPL v0.2 (hornet_cpl.extensions,
CPL.md sections 3.9, 3.11 and 3.12) and the validator rules for them.

The conformance vectors (``test-vectors/v0.2``) pin the verification
results; these tests cover the builders, the accessors and the emitter path.
"""

from __future__ import annotations

from typing import Any

import pytest

from hornet_cpl import CPLEmitter, InputRef, extensions, pel, validator
from hornet_cpl.extensions import LifecycleOperation, ResourceRefType
from hornet_cpl.types import CPLRecordError

LEASE = "lease:7f3a"


def _emit_transition(**overrides: Any) -> Any:
    """Emit a lease grant through the public API, with keyword overrides."""
    value = extensions.transition(ResourceRefType.LEASE, LEASE, None, "granted", 1)
    args: dict[str, Any] = {
        "producer_type": "orchestrator",
        "producer_id": "lease-broker",
        "operation": LifecycleOperation.GRANT,
        "content": extensions.transition_content(LifecycleOperation.GRANT, value),
        "input_refs": [extensions.subject_ref(ResourceRefType.LEASE, LEASE)],
        "extensions": {extensions.TRANSITION: value},
    }
    args.update(overrides)
    return CPLEmitter().emit(**args)


class TestVocabulary:
    def test_lifecycle_operations_are_registered_extension_values(self) -> None:
        values = [member.value for member in LifecycleOperation]
        assert len(values) == 15
        assert all(value.startswith("x-hcpl-") for value in values)
        assert "x-hcpl-grant" in values and "x-hcpl-transition" in values

    def test_resource_ref_types(self) -> None:
        assert [member.value for member in ResourceRefType] == [
            "x-hcpl-lease",
            "x-hcpl-capability",
            "x-hcpl-lane",
            "x-hcpl-storage-object",
            "x-hcpl-unresolved-record",
        ]

    def test_registered_names(self) -> None:
        assert extensions.TRANSITION in validator.REGISTERED_EXTENSIONS
        assert extensions.RETROACTIVE in validator.REGISTERED_EXTENSIONS


class TestBuilders:
    def test_subject_ref_is_an_identity_binding(self) -> None:
        ref = extensions.subject_ref(ResourceRefType.LANE, "lane:vllm-8010")
        assert ref == InputRef("x-hcpl-lane", "lane:vllm-8010", pel.content_hash(b"lane:vllm-8010"))

    def test_unresolved_record_ref(self) -> None:
        record_id = "cpl:00000001-0000-4000-8000-000000000001"
        ref = extensions.unresolved_record_ref(record_id)
        assert ref.ref_type == "x-hcpl-unresolved-record"
        assert ref.hash == pel.content_hash(record_id.encode())

    def test_transition_omits_absent_sequence(self) -> None:
        value = extensions.transition("x-hcpl-lease", LEASE, "granted", None)
        assert value == {
            "subject_type": "x-hcpl-lease",
            "subject_id": LEASE,
            "from": "granted",
            "to": None,
        }

    def test_transition_document_and_content(self) -> None:
        value = extensions.transition(ResourceRefType.LEASE, LEASE, None, "granted", 3)
        doc = extensions.transition_document("x-hcpl-grant", value, actor="broker")
        assert doc == {
            "operation": "x-hcpl-grant",
            "subject_type": "x-hcpl-lease",
            "subject_id": LEASE,
            "from": None,
            "to": "granted",
            "actor": "broker",
        }
        assert "sequence" not in doc
        assert extensions.transition_content("x-hcpl-grant", value, actor="broker") == (
            pel.canonicalize(doc)
        )

    def test_transition_document_refuses_to_replace_members(self) -> None:
        value = extensions.transition(ResourceRefType.LEASE, LEASE, None, "granted")
        with pytest.raises(ValueError, match="to"):
            extensions.transition_document("x-hcpl-grant", value, to="other")


class TestEmitAndValidate:
    def test_emitted_transition_verifies_with_its_content(self) -> None:
        record = _emit_transition()
        value = extensions.transition_of(record)
        assert value is not None and value["to"] == "granted"
        content = extensions.transition_content(LifecycleOperation.GRANT, value)
        report = validator.validate_record(record.to_dict(), content=content)
        assert report.valid and report.warnings == ()

    def test_emitting_without_the_subject_reference_fails(self) -> None:
        with pytest.raises(CPLRecordError) as info:
            _emit_transition(input_refs=[])
        assert info.value.code == "invalid_field"
        assert info.value.path == "/extensions/x-hcpl-transition/subject_id"

    def test_transition_of_absent_or_malformed(self) -> None:
        assert extensions.transition_of({"extensions": {"x-acme-a": 1}}) is None
        assert extensions.transition_of({"extensions": {"x-hcpl-transition": []}}) is None
        assert extensions.transition_of([]) is None

    def test_old_style_private_extension_values_still_validate(self) -> None:
        # The x-<vendor> form a pre-registration producer used stays valid.
        record = CPLEmitter().emit(
            producer_type="orchestrator",
            producer_id="svc",
            operation="x-acme-grant",
            content=b"{}",
            input_refs=[InputRef.for_content("x-acme-lease", LEASE, LEASE.encode())],
        )
        assert validator.validate_record(record.to_dict()).valid


class TestRelationsAndIterations:
    def _loop(self) -> tuple[Any, Any, Any, Any]:
        emitter = CPLEmitter()
        plan = emitter.emit(
            producer_type="agent", producer_id="planner", operation="plan", content="plan"
        )
        first = emitter.emit(
            producer_type="agent",
            producer_id="worker",
            operation="generate",
            content="draft 1",
            parent_records=[plan],
            extensions={extensions.ITERATION: extensions.iteration("loop", 1)},
        )
        review = emitter.emit(
            producer_type="agent",
            producer_id="reviewer",
            operation="review",
            content="rejected",
            parent_records=[first],
        )
        second = emitter.emit(
            producer_type="agent",
            producer_id="worker",
            operation="generate",
            content="draft 2",
            parent_records=[plan, first, review],
            extensions={
                extensions.ITERATION: extensions.iteration("loop", 2),
                extensions.RELATIONS: extensions.relations(
                    {
                        first.record_id: extensions.Relation.SUPERSEDES,
                        review.record_id: "triggered_by",
                    }
                ),
            },
        )
        return plan, first, review, second

    def test_parents_distinguish_consumed_trigger_and_superseded(self) -> None:
        plan, first, review, second = self._loop()
        assert extensions.parents(second) == [
            (plan.record_id, "derived_from"),
            (first.record_id, "supersedes"),
            (review.record_id, "triggered_by"),
        ]
        assert extensions.iteration_of(second) == {"loop_id": "loop", "iteration": 2}
        assert validator.validate_record(second.to_dict()).valid

    def test_parents_ignore_non_record_inputs(self) -> None:
        record = {
            "input_refs": [
                {"ref_type": "user_input", "ref_id": "u", "hash": pel.EMPTY_HASH},
                {"ref_type": "cpl_record", "ref_id": "cpl:x", "hash": pel.EMPTY_HASH},
            ],
            "extensions": {extensions.RELATIONS: {"cpl:x": 7}},
        }
        assert extensions.parents(record) == [("cpl:x", "")]
        assert extensions.parents({"input_refs": None}) == []
        assert extensions.iteration_of({}) is None

    def test_relations_builder_errors(self) -> None:
        with pytest.raises(ValueError):
            extensions.relations({})
        with pytest.raises(ValueError):
            extensions.relations({3: "supersedes"})  # type: ignore[dict-item]

    def test_relation_to_a_non_parent_is_refused_on_emit(self) -> None:
        with pytest.raises(CPLRecordError) as info:
            CPLEmitter().emit(
                producer_type="agent",
                producer_id="worker",
                operation="generate",
                content="x",
                extensions={extensions.RELATIONS: {"cpl:nope": "supersedes"}},
            )
        assert info.value.path == "/extensions/x-hcpl-relations/cpl:nope"


class TestProfiles:
    def test_profile_builder_and_accessors(self) -> None:
        value = extensions.profile(
            extensions.SigningProfile.CHAINED_ONLY,
            extensions.ContentProfile.DIGEST_ONLY,
            "policy",
        )
        assert value == {
            "signing": "chained-only",
            "content": "digest-only",
            "content_reason": "policy",
        }
        record = {"extensions": {extensions.PROFILE: value}}
        assert extensions.profile_of(record) == value
        assert extensions.content_withheld(record)
        assert not extensions.content_withheld({"extensions": {"x-acme-a": 1}})
        with pytest.raises(ValueError):
            extensions.profile()

    def test_chained_only_record_verifies_unsigned(self) -> None:
        record = CPLEmitter().emit(
            producer_type="tool",
            producer_id="lease-broker",
            operation="x-hcpl-grant",
            content="granted",
            extensions={extensions.PROFILE: extensions.profile("chained-only")},
        )
        report = validator.validate_record(record.to_dict())
        assert report.valid and report.signed is False
        refused = validator.validate_record(record.to_dict(), require_signature=True)
        assert refused.error_code == "profile_not_accepted"
        assert refused.error_path == "/extensions/x-hcpl-profile/signing"

    def test_emitter_refuses_to_sign_a_chained_only_record(self) -> None:
        class _Signer:
            def signature_for(self, record_dict: dict[str, Any]) -> dict[str, Any]:
                raise AssertionError("must not be called")

        with pytest.raises(CPLRecordError) as info:
            CPLEmitter().emit(
                producer_type="tool",
                producer_id="t",
                operation="generate",
                content="x",
                extensions={extensions.PROFILE: {"signing": "chained-only"}},
                signer=_Signer(),
            )
        assert info.value.path == "/extensions/x-hcpl-profile/signing"


class TestProfileNegotiation:
    def _bundle(self) -> dict[str, Any]:
        from hornet_cpl import MemoryRecordStore, chain

        emitter = CPLEmitter()
        root = emitter.emit(
            producer_type="tool",
            producer_id="t",
            operation="generate",
            content="root",
            extensions={extensions.PROFILE: extensions.profile("chained-only")},
        )
        tip = emitter.emit(
            producer_type="tool",
            producer_id="t",
            operation="compose",
            content="tip",
            parent_records=[root],
            extensions={extensions.PROFILE: extensions.profile("chained-only")},
        )
        return chain.collect(tip, MemoryRecordStore([root, tip]), "tip.txt")

    def test_default_verifier_refuses_by_name(self) -> None:
        from hornet_cpl import chain

        report = chain.verify_bundle(self._bundle(), None)
        assert report.error_code == "profile_not_accepted"
        assert report.error_path == "/records/0/extensions/x-hcpl-profile/signing"

    def test_accepting_verifier_reports_unsigned_records(self) -> None:
        from hornet_cpl import chain

        report = chain.verify_bundle(self._bundle(), None, accept_profiles=["chained-only"])
        assert report.valid
        assert [entry["signed"] for entry in report.records] == [False, False]

    @pytest.mark.parametrize("bad", ["chained-only", ["unsigned"], 3])
    def test_malformed_accept_profiles_is_a_caller_error(self, bad: Any) -> None:
        from hornet_cpl import chain

        with pytest.raises(ValueError):
            chain.verify_bundle(self._bundle(), None, accept_profiles=bad)
