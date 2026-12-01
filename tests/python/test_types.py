"""
Tests for CPL v0.2 type definitions (docs/specs/CPL.md section 3).

Covers the enum vocabularies, extension-value handling, the frozen block
dataclasses, ``unknown_fields`` and the ``Parameters`` helper.
"""

import dataclasses

import pytest

from hornet_cpl import (
    Context,
    ExecutionEnvironment,
    InputRef,
    Integrity,
    Operation,
    Origin,
    Parameters,
    ProducerType,
    ProviderRef,
    RefType,
    Signature,
    Transformation,
)
from hornet_cpl import pel
from hornet_cpl.record import CPL_VERSION
from hornet_cpl.types import CPLRecordError, EXT_PATTERN, coerce_enum

#: A well-formed placeholder hash (all-zero digest).
DUMMY = "sha256:" + "0" * 64


class TestEnums:
    """Vocabulary enums and their exact member order (CPL 3.2, 3.4)."""

    def test_producer_type_values(self) -> None:
        assert [m.value for m in ProducerType] == [
            "local_llm",
            "external_llm",
            "tool",
            "orchestrator",
            "agent",
            "human",
        ]

    def test_execution_environment_values(self) -> None:
        assert [m.value for m in ExecutionEnvironment] == ["local", "remote", "hybrid"]

    def test_operation_values(self) -> None:
        assert [m.value for m in Operation] == [
            "generate",
            "summarize",
            "translate",
            "plan",
            "route",
            "compose",
            "retrieve",
            "edit",
            "review",
            "verify",
            "build",
            "publish",
            "decide",
        ]

    def test_ref_type_values(self) -> None:
        assert [m.value for m in RefType] == [
            "cpl_record",
            "user_input",
            "memory",
            "document",
            "tool_result",
            "artifact",
            "attestation",
        ]

    def test_members_are_str_subclasses(self) -> None:
        assert isinstance(ProducerType.TOOL.value, str)
        assert ProducerType.TOOL == "tool"  # type: ignore[comparison-overlap]
        assert Operation.DECIDE == "decide"  # type: ignore[comparison-overlap]

    def test_cpl_version(self) -> None:
        assert CPL_VERSION == "0.2"


class TestCoerceEnum:
    """coerce_enum: known values become members, extensions stay strings."""

    def test_known_value_becomes_member(self) -> None:
        assert coerce_enum("local_llm", ProducerType, True, "/p") is ProducerType.LOCAL_LLM
        assert coerce_enum(ProducerType.TOOL, ProducerType, True, "/p") is ProducerType.TOOL

    def test_extension_value_stays_plain_string(self) -> None:
        value = coerce_enum("x-acme-bot", ProducerType, True, "/p")
        assert value == "x-acme-bot"
        assert not isinstance(value, ProducerType)

    def test_extension_pattern(self) -> None:
        assert EXT_PATTERN.fullmatch("x-hcpl-retroactive")
        assert EXT_PATTERN.fullmatch("x-a-b")
        assert not EXT_PATTERN.fullmatch("x-acme")
        assert not EXT_PATTERN.fullmatch("X-a-b")
        assert not EXT_PATTERN.fullmatch("x-acme-")
        assert not EXT_PATTERN.fullmatch("acme-x")

    def test_extension_rejected_where_not_allowed(self) -> None:
        with pytest.raises(CPLRecordError) as exc:
            coerce_enum("x-acme-edge", ExecutionEnvironment, False, "/e")
        assert exc.value.code == "invalid_field"
        assert exc.value.path == "/e"

    def test_invalid_value_raises(self) -> None:
        for value in ("robot", "Local_llm", 5, None, 1.5):
            with pytest.raises(CPLRecordError) as exc:
                coerce_enum(value, Operation, True, "/op")
            assert exc.value.code == "invalid_field"
            assert exc.value.path == "/op"

    def test_cpl_record_error_attributes(self) -> None:
        err = CPLRecordError("invalid_field", "/origin/producer_id", "expected a string")
        assert err.code == "invalid_field"
        assert err.path == "/origin/producer_id"
        assert isinstance(err, ValueError)
        assert "/origin/producer_id" in str(err)


class TestInputRef:
    """InputRef: (ref_type, ref_id, hash) plus unknown fields."""

    def test_instantiation(self) -> None:
        ref = InputRef(
            ref_type=RefType.USER_INPUT,
            ref_id="input-123",
            hash=pel.content_hash("the input"),
        )
        assert ref.ref_type == RefType.USER_INPUT
        assert ref.ref_id == "input-123"
        assert ref.hash.startswith("sha256:")
        assert ref.unknown_fields == {}

    def test_with_all_ref_types(self) -> None:
        for ref_type in RefType:
            ref = InputRef(ref_type=ref_type, ref_id="test-id", hash=pel.EMPTY_HASH)
            assert ref.ref_type is ref_type

    def test_extension_ref_type(self) -> None:
        ref = InputRef(ref_type="x-acme-blob", ref_id="b-1", hash=pel.EMPTY_HASH)
        assert ref.ref_type == "x-acme-blob"

    def test_for_content_hashes_the_data(self) -> None:
        ref = InputRef.for_content("user_input", "request:abc123", "Summarize this.")
        assert ref.ref_type == "user_input"
        assert ref.hash == pel.content_hash("Summarize this.")

    def test_for_content_accepts_bytes(self) -> None:
        ref = InputRef.for_content(RefType.DOCUMENT, "doc-1", b"raw bytes")
        assert ref.hash == pel.content_hash(b"raw bytes")

    def test_for_record_uses_record_identity(self) -> None:
        class _R:
            record_id = "cpl:550e8400-e29b-41d4-a716-446655440000"
            integrity = Integrity(content_hash=pel.EMPTY_HASH, record_hash=DUMMY)

        ref = InputRef.for_record(_R())
        assert ref.ref_type is RefType.CPL_RECORD
        assert ref.ref_id == _R().record_id
        assert ref.hash == _R().integrity.record_hash


class TestProviderRef:
    """ProviderRef: (provider, request_id)."""

    def test_instantiation(self) -> None:
        ref = ProviderRef(provider="openai", request_id="req-abc123")
        assert ref.provider == "openai"
        assert ref.request_id == "req-abc123"
        assert ref.unknown_fields == {}


class TestOrigin:
    """Origin block (CPL 3.2): all four members required."""

    def test_instantiation(self, sample_origin: Origin) -> None:
        assert sample_origin.producer_type == ProducerType.LOCAL_LLM
        assert sample_origin.producer_id == "ollama/qwen3:30b"
        assert sample_origin.producer_version == "1.0.0"
        assert sample_origin.execution_environment == ExecutionEnvironment.LOCAL
        assert sample_origin.unknown_fields == {}

    def test_all_producer_types(self) -> None:
        for producer_type in ProducerType:
            origin = Origin(
                producer_type=producer_type,
                producer_id="test-producer",
                producer_version="1.0.0",
                execution_environment=ExecutionEnvironment.LOCAL,
            )
            assert origin.producer_type is producer_type

    def test_all_execution_environments(self) -> None:
        for env in ExecutionEnvironment:
            origin = Origin(
                producer_type=ProducerType.LOCAL_LLM,
                producer_id="test-producer",
                producer_version="1.0.0",
                execution_environment=env,
            )
            assert origin.execution_environment is env


class TestTransformation:
    """Transformation block (CPL 3.4)."""

    def test_minimal_instantiation(self) -> None:
        transformation = Transformation(
            operation=Operation.GENERATE,
            parameters_hash=pel.EMPTY_HASH,
        )
        assert transformation.operation == Operation.GENERATE
        assert transformation.parameters is None
        assert transformation.system_prompt_hash is None
        assert transformation.input_hash is None
        assert transformation.hash_alg is None
        assert transformation.hash_key_id is None
        assert transformation.description is None

    def test_full_instantiation(self, sample_transformation: Transformation) -> None:
        t = sample_transformation
        assert t.operation == Operation.GENERATE
        assert t.parameters_hash.startswith("sha256:")
        assert t.description == "Generate a response to user query"
        assert t.parameters == sample_transformation.parameters
        assert t.system_prompt_hash is not None
        assert t.system_prompt_hash.startswith("sha256:")
        assert t.input_hash is not None
        assert t.input_hash.startswith("sha256:")

    def test_all_operations(self) -> None:
        for operation in Operation:
            transformation = Transformation(
                operation=operation,
                parameters_hash=pel.EMPTY_HASH,
            )
            assert transformation.operation is operation

    def test_extension_operation(self) -> None:
        transformation = Transformation(
            operation="x-acme-lint",
            parameters_hash=pel.EMPTY_HASH,
        )
        assert transformation.operation == "x-acme-lint"

    def test_parameters_stored_exactly(self) -> None:
        params = {"temperature": 1.0, "unknown_param": "kept"}
        transformation = Transformation(
            operation=Operation.GENERATE,
            parameters_hash=pel.parameters_hash(params),
            parameters=params,
        )
        assert transformation.parameters == params


class TestContext:
    """Context block (CPL 3.5): tuples or None (absent)."""

    def test_defaults_are_absent(self) -> None:
        context = Context()
        assert context.models_used is None
        assert context.datasets is None
        assert context.planning_docs is None
        assert context.memory_sources is None
        assert context.tools_invoked is None
        assert context.provider_refs is None
        assert context.unknown_fields == {}

    def test_full_instantiation(self, sample_context: Context) -> None:
        assert sample_context.models_used == ("qwen3:30b",)
        assert sample_context.datasets == ("wiki-corpus",)
        assert sample_context.planning_docs == ()
        assert sample_context.memory_sources == ("conversation-history",)
        assert sample_context.tools_invoked == ("search",)
        assert sample_context.provider_refs is not None
        assert len(sample_context.provider_refs) == 2
        assert sample_context.provider_refs[0].provider == "openai"
        assert sample_context.provider_refs[1].provider == "anthropic"


class TestSignature:
    """Signature object (CPL 3.6): no certificate_chain in v0.2."""

    def test_instantiation(self) -> None:
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="signer-001",
            signed_at="2026-01-19T10:30:00.250Z",
            value="c2ln",
        )
        assert signature.algorithm == "ed25519"
        assert signature.signer_id == "signer-001"
        assert signature.value == "c2ln"
        assert signature.timestamp_token is None

    def test_with_timestamp_token(self) -> None:
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="signer-001",
            signed_at="2026-01-19T10:30:00.250Z",
            value="c2ln",
            timestamp_token="A" * 64,
        )
        assert signature.timestamp_token == "A" * 64

    def test_no_certificate_chain_field(self) -> None:
        assert "certificate_chain" not in {f.name for f in dataclasses.fields(Signature)}


class TestIntegrity:
    """Integrity block (CPL 3.6): content_hash + record_hash, no parent_hashes."""

    def test_minimal_instantiation(self) -> None:
        integrity = Integrity(
            content_hash=pel.content_hash("x"),
            record_hash=DUMMY,
        )
        assert integrity.content_hash.startswith("sha256:")
        assert integrity.record_hash == DUMMY
        assert integrity.signature is None
        assert integrity.unknown_fields == {}

    def test_no_parent_hashes_field(self) -> None:
        assert "parent_hashes" not in {f.name for f in dataclasses.fields(Integrity)}

    def test_with_signature(self) -> None:
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="signer-001",
            signed_at="2026-01-19T10:30:00.250Z",
            value="c2ln",
        )
        integrity = Integrity(
            content_hash=pel.content_hash("x"),
            record_hash=DUMMY,
            signature=signature,
        )
        assert integrity.signature is signature


class TestParameters:
    """The Parameters helper: to_dict() omits None members."""

    def test_defaults(self) -> None:
        params = Parameters()
        assert params.temperature is None
        assert params.top_p is None
        assert params.top_k is None
        assert params.max_tokens is None
        assert params.seed is None
        assert params.stop_sequences == ()
        assert params.provider_specific == {}

    def test_all_fields(self) -> None:
        params = Parameters(
            temperature=0.8,
            top_p=0.95,
            top_k=50,
            max_tokens=4096,
            seed=12345,
            stop_sequences=("[END]", "###"),
            provider_specific={"custom_param": "value"},
        )
        assert params.to_dict() == {
            "temperature": 0.8,
            "top_p": 0.95,
            "top_k": 50,
            "max_tokens": 4096,
            "seed": 12345,
            "stop_sequences": ["[END]", "###"],
            "provider_specific": {"custom_param": "value"},
        }

    def test_partial_fields(self) -> None:
        params = Parameters(temperature=0.5, max_tokens=1024)
        assert params.to_dict() == {"temperature": 0.5, "max_tokens": 1024}

    def test_empty_helpers_omitted(self) -> None:
        assert Parameters().to_dict() == {}

    def test_present_empty_stop_sequences_kept(self) -> None:
        params = Parameters(stop_sequences=())
        assert params.to_dict() == {}

    def test_to_dict_returns_fresh_containers(self) -> None:
        params = Parameters(stop_sequences=("[END]",), provider_specific={"a": 1})
        first = params.to_dict()
        first["stop_sequences"].append("mutated")
        first["provider_specific"]["a"] = 2
        second = params.to_dict()
        assert second == {"stop_sequences": ["[END]"], "provider_specific": {"a": 1}}
