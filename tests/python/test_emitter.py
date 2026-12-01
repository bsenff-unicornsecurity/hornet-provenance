"""
Tests for the CPL v0.2 emitter (CPLEmitter, CPL.md section 3).

The emitter coerces its vocabulary arguments, computes the parameter and
prompt hashes via :mod:`hornet_cpl.pel`, and delegates to
``CPLRecord.create``.
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from hornet_cpl import (
    EMPTY_HASH,
    CPLEmitter,
    ExecutionEnvironment,
    InputRef,
    Operation,
    Origin,
    Parameters,
    ProducerType,
    ProviderRef,
    RefType,
)
from hornet_cpl import CPLRecord, Transformation, pel, validator
from hornet_cpl.types import CPLRecordError

CONTENT = "The capital of France is Paris."


class _DictSigner:
    """A signer whose ``signature_for`` returns a fixed signature dict."""

    def signature_for(self, record_dict: dict[str, Any]) -> dict[str, Any]:
        return {
            "algorithm": "ed25519",
            "key_id": "ed25519:" + "B" * 43,
            "signer_id": "dict-signer",
            "signed_at": "2026-01-19T10:30:00.000Z",
            "value": "c2ln",
        }


class _BlockSigner:
    """A signer using the ``signature_for`` boundary."""

    def signature_for(self, record_dict: dict[str, Any]) -> dict[str, Any]:
        return {
            "algorithm": "ed25519",
            "key_id": "ed25519:" + "C" * 43,
            "signer_id": "block-signer",
            "signed_at": "2026-01-19T11:00:00.000Z",
            "value": "dmFsdWU=",
            "timestamp_token": "D" * 64,
        }


class _SignOnlySigner:
    """A signer exposing only a ``sign`` method (no ``signature_for``)."""

    def sign(self, record_dict: dict[str, Any]) -> None:
        raise AssertionError("sign must never be called")


class TestEmitBasics:
    """Core behavior of emit()."""

    def test_minimal_emit(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="ollama/qwen3:30b",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        assert record.cpl_version == "0.2"
        assert record.record_id.startswith("cpl:")
        assert record.origin.producer_type == ProducerType.LOCAL_LLM
        assert record.origin.producer_id == "ollama/qwen3:30b"
        assert record.origin.producer_version == "unknown"
        assert record.origin.execution_environment == ExecutionEnvironment.LOCAL
        assert record.transformation.operation == Operation.GENERATE
        assert record.transformation.parameters_hash == EMPTY_HASH
        assert record.transformation.parameters is None
        assert record.input_refs == ()
        assert record.context is None
        assert record.extensions is None
        assert record.verify_record_hash()
        assert record.verify_integrity(CONTENT)
        data = record.to_dict()
        assert "context" not in data
        assert "extensions" not in data

    def test_default_environment(self) -> None:
        remote = CPLEmitter(default_environment=ExecutionEnvironment.REMOTE)
        record = remote.emit(
            producer_type=ProducerType.EXTERNAL_LLM,
            producer_id="openai/gpt-x",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        assert record.origin.execution_environment == ExecutionEnvironment.REMOTE

    def test_string_enum_values(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type="tool",
            producer_id="search",
            operation="summarize",
            content=CONTENT,
        )
        assert record.origin.producer_type == ProducerType.TOOL
        assert record.transformation.operation == Operation.SUMMARIZE

    def test_extension_values(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type="x-acme-bot",
            producer_id="bot",
            operation="x-acme-lint",
            content=CONTENT,
        )
        assert record.origin.producer_type == "x-acme-bot"
        assert record.transformation.operation == "x-acme-lint"

    def test_invalid_vocabulary_values(self, emitter: CPLEmitter) -> None:
        with pytest.raises(CPLRecordError) as exc:
            emitter.emit(
                producer_type="robot",
                producer_id="x",
                operation=Operation.GENERATE,
                content=CONTENT,
            )
        assert exc.value.code == "invalid_field"
        assert exc.value.path == "/origin/producer_type"
        with pytest.raises(CPLRecordError) as exc:
            emitter.emit(
                producer_type=ProducerType.TOOL,
                producer_id="x",
                operation="nope",
                content=CONTENT,
            )
        assert exc.value.path == "/transformation/operation"
        with pytest.raises(CPLRecordError) as exc:
            emitter.emit(
                producer_type=ProducerType.TOOL,
                producer_id="x",
                operation=Operation.GENERATE,
                content=CONTENT,
                execution_environment="x-acme-edge",
            )
        assert exc.value.code == "invalid_field"
        assert exc.value.path == "/origin/execution_environment"

    def test_record_and_timestamp_fixing(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            record_id="cpl:550e8400-e29b-41d4-a716-446655440000",
            timestamp_utc="2026-01-19T10:30:00.000Z",
        )
        assert record.record_id == "cpl:550e8400-e29b-41d4-a716-446655440000"
        assert record.timestamp_utc == "2026-01-19T10:30:00.000Z"


class TestParameters:
    """Parameter handling (stored exactly, hashed via PEL)."""

    def test_dict_parameters_stored_exactly(self, emitter: CPLEmitter) -> None:
        params: dict[str, Any] = {"temperature": 1.0, "provider_specific": {"custom": "kept"}}
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            parameters=params,
        )
        assert record.transformation.parameters == params
        assert record.transformation.parameters_hash == pel.parameters_hash(params)
        # The stored dict is a copy: mutating the input must not leak in.
        params["temperature"] = 0.1
        params["provider_specific"]["custom"] = "changed"
        assert record.transformation.parameters == {
            "temperature": 1.0,
            "provider_specific": {"custom": "kept"},
        }

    def test_parameters_object(self, emitter: CPLEmitter, sample_parameters: Parameters) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            parameters=sample_parameters,
        )
        assert record.transformation.parameters == sample_parameters.to_dict()
        assert record.transformation.parameters_hash == pel.parameters_hash(
            sample_parameters.to_dict()
        )

    def test_no_parameters(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        assert record.transformation.parameters_hash == EMPTY_HASH
        assert "parameters" not in record.to_dict()["transformation"]

    def test_empty_dict_parameters(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            parameters={},
        )
        assert record.transformation.parameters == {}
        assert record.transformation.parameters_hash == pel.parameters_hash({})
        assert record.to_dict()["transformation"]["parameters"] == {}


class TestPrompts:
    """Prompt hashing: only the hashes are stored (PEL 3.6)."""

    def test_plain_prompt_hashes(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            system_prompt="You are helpful.",
            input_prompt="Question?",
        )
        t = record.transformation
        assert t.system_prompt_hash == pel.prompt_hash("You are helpful.")
        assert t.input_hash == pel.prompt_hash("Question?")
        assert t.hash_alg is None
        assert t.hash_key_id is None

    def test_keyed_prompt_hashes(self, emitter: CPLEmitter) -> None:
        key = b"0" * 32
        record = emitter.emit(
            producer_type=ProducerType.EXTERNAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            system_prompt="You are helpful.",
            input_prompt="Question?",
            prompt_hash_key=key,
            hash_key_id="k-1",
        )
        t = record.transformation
        assert t.hash_alg == "hmac-sha256"
        assert t.hash_key_id == "k-1"
        assert t.system_prompt_hash == pel.prompt_hash("You are helpful.", key)
        assert t.input_hash == pel.prompt_hash("Question?", key)
        assert t.system_prompt_hash.startswith("hmac-sha256:")

    def test_prompt_xor_key(self, emitter: CPLEmitter) -> None:
        for kwargs in (
            {"prompt_hash_key": b"0" * 32},
            {"hash_key_id": "k-1"},
        ):
            with pytest.raises(ValueError):
                emitter.emit(
                    producer_type=ProducerType.LOCAL_LLM,
                    producer_id="p",
                    operation=Operation.GENERATE,
                    content=CONTENT,
                    **kwargs,
                )

    def test_no_prompt_no_hashes(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        data = record.to_dict()["transformation"]
        assert "system_prompt_hash" not in data
        assert "input_hash" not in data
        assert "hash_alg" not in data
        assert "hash_key_id" not in data


class TestContext:
    """Context is present exactly when a context argument is given."""

    def test_all_context_arguments(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            models_used=("m1", "m2"),
            datasets=("d1",),
            planning_docs=("p1",),
            memory_sources=("ms1",),
            tools_invoked=("t1",),
            provider_refs=(ProviderRef(provider="openai", request_id="req-1"),),
        )
        context = record.context
        assert context is not None
        assert context.models_used == ("m1", "m2")
        assert context.datasets == ("d1",)
        assert context.planning_docs == ("p1",)
        assert context.memory_sources == ("ms1",)
        assert context.tools_invoked == ("t1",)
        assert context.provider_refs is not None
        assert len(context.provider_refs) == 1
        assert context.provider_refs[0].provider == "openai"
        assert record.to_dict()["context"]["models_used"] == ["m1", "m2"]

    def test_partial_context(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            models_used=("m1",),
        )
        data = record.to_dict()["context"]
        assert set(data) == {"models_used"}

    def test_no_context_when_absent(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        assert record.context is None
        assert "context" not in record.to_dict()


class TestReferences:
    """input_refs and parent_records."""

    def test_input_refs(self, emitter: CPLEmitter) -> None:
        refs = (
            InputRef.for_content(RefType.USER_INPUT, "u-1", "input"),
            InputRef.for_content(RefType.MEMORY, "m-1", "memory"),
        )
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            input_refs=refs,
        )
        assert record.input_refs == refs

    def test_parent_records(self, emitter: CPLEmitter, sample_origin: Origin) -> None:
        from hornet_cpl import CPLRecord, Transformation

        parent = CPLRecord.create(
            origin=sample_origin,
            transformation=Transformation(operation=Operation.PLAN, parameters_hash=EMPTY_HASH),
            content="parent content",
        )
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.SUMMARIZE,
            content=CONTENT,
            parent_records=(parent,),
            input_refs=(InputRef.for_content(RefType.DOCUMENT, "doc-1", "text"),),
        )
        assert record.input_refs[0] == InputRef.for_record(parent)
        assert record.input_refs[0].ref_type == RefType.CPL_RECORD
        assert record.input_refs[0].hash == parent.integrity.record_hash

    def test_duplicate_refs_rejected(self, emitter: CPLEmitter) -> None:
        ref = InputRef.for_content(RefType.USER_INPUT, "same", "data")
        with pytest.raises(CPLRecordError) as exc:
            emitter.emit(
                producer_type=ProducerType.LOCAL_LLM,
                producer_id="p",
                operation=Operation.GENERATE,
                content=CONTENT,
                input_refs=(ref, ref),
            )
        assert exc.value.code == "duplicate_input_ref"


class TestExtensionsAndDescription:
    def test_description(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            description="Generate the answer",
        )
        assert record.transformation.description == "Generate the answer"

    def test_extensions(self, emitter: CPLEmitter) -> None:
        extensions = {"x-hcpl-note": {"n": 1}}
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            extensions=extensions,
        )
        assert record.extensions == extensions
        extensions["x-hcpl-note"]["n"] = 99
        assert record.extensions == {"x-hcpl-note": {"n": 1}}

    def test_bad_extensions_rejected(self, emitter: CPLEmitter) -> None:
        with pytest.raises(CPLRecordError) as exc:
            emitter.emit(
                producer_type=ProducerType.LOCAL_LLM,
                producer_id="p",
                operation=Operation.GENERATE,
                content=CONTENT,
                extensions={"bad": 1},
            )
        assert exc.value.code == "invalid_field"


class TestSigner:
    """The signer boundary: signature_for only."""

    def test_signer_dict(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            signer=_DictSigner(),
        )
        signature = record.integrity.signature
        assert signature is not None
        assert signature.algorithm == "ed25519"
        assert signature.signer_id == "dict-signer"
        assert record.verify_record_hash()

    def test_signature_for_block(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
            signer=_BlockSigner(),
        )
        assert record.integrity.signature is not None
        assert record.integrity.signature.signer_id == "block-signer"
        assert record.integrity.signature.timestamp_token == "D" * 64

    def test_sign_only_object_rejected(self, emitter: CPLEmitter) -> None:
        with pytest.raises(TypeError, match="signature_for"):
            emitter.emit(
                producer_type=ProducerType.LOCAL_LLM,
                producer_id="p",
                operation=Operation.GENERATE,
                content=CONTENT,
                signer=_SignOnlySigner(),
            )
        assert emitter.get_records() == []

    def test_no_signer(self, emitter: CPLEmitter) -> None:
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=CONTENT,
        )
        assert record.integrity.signature is None


class TestRecordCollection:
    """get_records / clear."""

    def test_get_records(self, emitter: CPLEmitter) -> None:
        r1 = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content="one",
        )
        r2 = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content="two",
        )
        records = emitter.get_records()
        assert records == [r1, r2]
        # A copy: mutating it must not affect the emitter's state.
        records.append(r1)
        assert len(emitter.get_records()) == 2

    def test_clear(self, emitter: CPLEmitter) -> None:
        emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content="one",
        )
        emitter.clear()
        assert emitter.get_records() == []


class _RecordingSigner:
    """A signer that counts its ``signature_for`` calls."""

    def __init__(self) -> None:
        self.calls = 0

    def signature_for(self, record_dict: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return _DictSigner().signature_for(record_dict)


def _emit_minimal(emitter: CPLEmitter, signer: Any = None, **kwargs: Any) -> Any:
    args: dict[str, Any] = {
        "producer_type": ProducerType.LOCAL_LLM,
        "producer_id": "p",
        "operation": Operation.GENERATE,
        "content": CONTENT,
    }
    args.update(kwargs)
    return emitter.emit(signer=signer, **args)


class TestRecordModelValidation:
    """emit validates the record it builds (validator.check_record_model)
    and raises CPLRecordError(code, path) before hashing or signing."""

    def test_unknown_parameter_member_rejected(self, emitter: CPLEmitter) -> None:
        signer = _RecordingSigner()
        with pytest.raises(CPLRecordError) as info:
            _emit_minimal(emitter, signer, parameters={"k": 3})
        assert info.value.code == "unknown_field"
        assert info.value.path == "/transformation/parameters/k"
        # Nothing was signed and nothing was recorded.
        assert signer.calls == 0
        assert emitter.get_records() == []

    def test_first_finding_is_raised(self, emitter: CPLEmitter) -> None:
        params = {"temperature": 3.0, "top_k": -1, "b": 1, "a": 2}
        built = {
            "cpl_version": "0.2",
            "record_id": "cpl:550e8400-e29b-41d4-a716-446655440000",
            "timestamp_utc": "2026-01-19T10:30:00.000Z",
            "origin": {
                "producer_type": "local_llm",
                "producer_id": "p",
                "producer_version": "unknown",
                "execution_environment": "local",
            },
            "input_refs": [],
            "transformation": {
                "operation": "generate",
                "parameters": params,
                "parameters_hash": pel.parameters_hash(params),
            },
            "integrity": {"content_hash": EMPTY_HASH, "record_hash": EMPTY_HASH},
        }
        errors = [f for f in validator.check_record_model(built) if f.severity == "error"]
        with pytest.raises(CPLRecordError) as info:
            _emit_minimal(emitter, parameters=params)
        assert (info.value.code, info.value.path) == (errors[0].code, errors[0].path)
        assert (info.value.code, info.value.path) == (
            "unknown_field",
            "/transformation/parameters/a",
        )

    @pytest.mark.parametrize(
        "params, path",
        [
            ({"temperature": 2.5}, "/transformation/parameters/temperature"),
            ({"top_p": -0.1}, "/transformation/parameters/top_p"),
            ({"max_tokens": 0}, "/transformation/parameters/max_tokens"),
            ({"stop_sequences": ["a", 1]}, "/transformation/parameters/stop_sequences/1"),
            ({"provider_specific": []}, "/transformation/parameters/provider_specific"),
        ],
    )
    def test_invalid_parameter_values_rejected(
        self, emitter: CPLEmitter, params: dict[str, Any], path: str
    ) -> None:
        with pytest.raises(CPLRecordError) as info:
            _emit_minimal(emitter, parameters=params)
        assert (info.value.code, info.value.path) == ("invalid_field", path)

    def test_valid_parameters_still_emit(self, emitter: CPLEmitter) -> None:
        params = {
            "temperature": 0.2,
            "top_p": 0.9,
            "top_k": 40,
            "max_tokens": 16,
            "seed": 7,
            "stop_sequences": ["END"],
            "provider_specific": {"anything": {"goes": [1, None]}},
        }
        record = _emit_minimal(emitter, parameters=params)
        assert record.transformation.parameters == params
        assert validator.validate_record(record.to_dict()).valid

    def test_unregistered_extension_is_only_a_warning(self, emitter: CPLEmitter) -> None:
        record = _emit_minimal(emitter, extensions={"x-acme-note": 1})
        assert record.extensions == {"x-acme-note": 1}

    def test_create_validates_only_when_asked(self, sample_origin: Origin) -> None:
        params = {"k": 3}

        def build(validate: bool) -> CPLRecord:
            return CPLRecord.create(
                origin=sample_origin,
                transformation=Transformation(
                    Operation.GENERATE, pel.parameters_hash(params), parameters=params
                ),
                content=CONTENT,
                validate=validate,
            )

        assert build(False).to_dict()["transformation"]["parameters"] == params
        with pytest.raises(CPLRecordError) as info:
            build(True)
        assert (info.value.code, info.value.path) == (
            "unknown_field",
            "/transformation/parameters/k",
        )


_CPL_TEXT = (Path(__file__).resolve().parents[2] / "docs" / "specs" / "CPL.md").read_text(
    encoding="utf-8"
)
_EXAMPLE_A, _EXAMPLE_B = [
    json.loads(block)
    for block in re.findall(
        "```json\n(.*?)```",
        _CPL_TEXT.split("### 3.8")[1].split("### 3.9")[0],
        re.DOTALL,
    )
]
_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


class _FixedTimeSigner:
    """A Signer whose signatures carry a fixed signed_at."""

    def __init__(self, signed_at: str) -> None:
        pytest.importorskip("cryptography")
        from hornet_cpl import signing

        seed = signing.b64url_encode(bytes.fromhex(_SEED_HEX))
        self._signer = signing.Signer(seed, "example-signer")
        self._signed_at = signed_at

    def signature_for(self, record: dict[str, Any]) -> Any:
        return self._signer.signature_for(record, signed_at=self._signed_at)


def test_emit_reproduces_spec_examples() -> None:
    """Emitting Examples A and B (CPL 3.8) from their inputs is unchanged."""
    emitter = CPLEmitter()
    record_a = emitter.emit(
        producer_type="local_llm",
        producer_id="ollama:qwen3:30b",
        producer_version="q4_k_m",
        operation="generate",
        content="Release 0.2 binds every input by hash.",
        parameters={"temperature": 0.7, "max_tokens": 256},
        input_refs=[
            InputRef.for_content(
                RefType.USER_INPUT, "request:abc123", "Summarize the release notes."
            )
        ],
        models_used=["qwen3:30b@q4_k_m"],
        record_id=_EXAMPLE_A["record_id"],
        timestamp_utc=_EXAMPLE_A["timestamp_utc"],
        signer=_FixedTimeSigner("2026-01-19T10:30:00.250Z"),
    )
    assert pel.canonicalize(record_a.to_dict()) == pel.canonicalize(_EXAMPLE_A)

    record_b = emitter.emit(
        producer_type="orchestrator",
        producer_id="example-orchestrator",
        producer_version="v2.1.0",
        operation="compose",
        content="Release 0.2 binds every input by hash. No search results were found.",
        description="Combined the model response with search results",
        parent_records=[record_a],
        input_refs=[InputRef.for_content(RefType.TOOL_RESULT, "search:query123", '{"results":[]}')],
        tools_invoked=["search@v1.2"],
        extensions=_EXAMPLE_B["extensions"],
        record_id=_EXAMPLE_B["record_id"],
        timestamp_utc=_EXAMPLE_B["timestamp_utc"],
        signer=_FixedTimeSigner("2026-01-20T09:00:00.000Z"),
    )
    assert pel.canonicalize(record_b.to_dict()) == pel.canonicalize(_EXAMPLE_B)
