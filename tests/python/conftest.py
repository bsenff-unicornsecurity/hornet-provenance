"""
Pytest fixtures for HORNET CPL Framework tests (CPL v0.2).

Every hash in the fixtures comes from :mod:`hornet_cpl.pel`; the record
model never hashes anything itself.
"""

import pytest

from hornet_cpl import (
    CPLRecord,
    CPLEmitter,
    CPLValidator,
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
    Transformation,
)
from hornet_cpl import pel

#: The content the sample records were created from.
SAMPLE_CONTENT = "The capital of France is Paris."

#: A well-formed placeholder record hash (all-zero digest).
DUMMY_HASH = "sha256:" + "0" * 64


@pytest.fixture
def sample_origin() -> Origin:
    """A valid Origin block."""
    return Origin(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="ollama/qwen3:30b",
        producer_version="1.0.0",
        execution_environment=ExecutionEnvironment.LOCAL,
    )


@pytest.fixture
def sample_parameters() -> Parameters:
    """A valid Parameters helper with every member populated."""
    return Parameters(
        temperature=0.7,
        top_p=0.9,
        top_k=40,
        max_tokens=2048,
        seed=42,
        stop_sequences=("</s>", "[END]"),
        provider_specific={"num_ctx": 8192},
    )


@pytest.fixture
def sample_transformation(sample_parameters: Parameters) -> Transformation:
    """A valid Transformation block with real PEL hashes."""
    params_dict = sample_parameters.to_dict()
    system_prompt = "You are a helpful assistant."
    input_prompt = "What is the capital of France?"
    return Transformation(
        operation=Operation.GENERATE,
        parameters_hash=pel.parameters_hash(params_dict),
        parameters=params_dict,
        description="Generate a response to user query",
        system_prompt_hash=pel.prompt_hash(system_prompt),
        input_hash=pel.prompt_hash(input_prompt),
    )


@pytest.fixture
def sample_context() -> Context:
    """A valid Context block with provider references."""
    return Context(
        models_used=("qwen3:30b",),
        datasets=("wiki-corpus",),
        planning_docs=(),
        memory_sources=("conversation-history",),
        tools_invoked=("search",),
        provider_refs=(
            ProviderRef(provider="openai", request_id="req-12345"),
            ProviderRef(provider="anthropic", request_id="msg-67890"),
        ),
    )


@pytest.fixture
def sample_integrity() -> Integrity:
    """A valid unsigned Integrity block over the sample content."""
    return Integrity(
        content_hash=pel.content_hash(SAMPLE_CONTENT),
        record_hash=DUMMY_HASH,
    )


@pytest.fixture
def sample_input_refs() -> tuple[InputRef, ...]:
    """References to inputs other than parent records."""
    return (
        InputRef.for_content(RefType.USER_INPUT, "user-input-001", "user question"),
        InputRef.for_content(RefType.MEMORY, "mem-context-002", "memory context"),
    )


@pytest.fixture
def sample_record(
    sample_origin: Origin,
    sample_transformation: Transformation,
    sample_context: Context,
    sample_input_refs: tuple[InputRef, ...],
) -> CPLRecord:
    """A complete valid CPL record."""
    return CPLRecord.create(
        origin=sample_origin,
        transformation=sample_transformation,
        content=SAMPLE_CONTENT,
        input_refs=sample_input_refs,
        context=sample_context,
    )


@pytest.fixture
def sample_chain(sample_origin: Origin) -> list[CPLRecord]:
    """Three linked records (each references the previous one)."""
    content1 = "Initial planning for the project."
    transformation1 = Transformation(
        operation=Operation.PLAN,
        parameters_hash=pel.EMPTY_HASH,
        description="Create initial project plan",
    )
    record1 = CPLRecord.create(
        origin=sample_origin,
        transformation=transformation1,
        content=content1,
    )

    content2 = "Summarizing the project plan."
    transformation2 = Transformation(
        operation=Operation.SUMMARIZE,
        parameters_hash=pel.EMPTY_HASH,
        description="Summarize the plan",
    )
    record2 = CPLRecord.create(
        origin=sample_origin,
        transformation=transformation2,
        content=content2,
        parent_records=(record1,),
    )

    content3 = "Final execution report."
    transformation3 = Transformation(
        operation=Operation.GENERATE,
        parameters_hash=pel.EMPTY_HASH,
        description="Generate final report",
    )
    record3 = CPLRecord.create(
        origin=sample_origin,
        transformation=transformation3,
        content=content3,
        parent_records=(record2,),
    )

    return [record1, record2, record3]


@pytest.fixture
def emitter() -> CPLEmitter:
    """A fresh CPLEmitter instance."""
    return CPLEmitter()


@pytest.fixture
def validator() -> CPLValidator:
    """A fresh CPLValidator instance."""
    return CPLValidator()
