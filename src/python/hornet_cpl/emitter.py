"""
CPLEmitter: builds CPL v0.2 provenance records (docs/specs/CPL.md section 3).

The emitter coerces its vocabulary arguments against the CPL 3.2 / 3.4
vocabulary (accepting extension values where the spec allows them), computes
every hash via :mod:`hornet_cpl.pel`, and delegates construction to
:meth:`hornet_cpl.record.CPLRecord.create`, which computes the content and
record hashes.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Optional, Sequence, Union

from . import pel
from .record import CPLRecord
from .types import (
    Context,
    CPLRecordError,
    ExecutionEnvironment,
    InputRef,
    Operation,
    Origin,
    Parameters,
    ProducerType,
    ProviderRef,
    Transformation,
    coerce_enum,
)

__all__ = ["CPLEmitter", "EMPTY_HASH"]

#: H of the empty byte string (PEL 3.1), re-exported for convenience.
EMPTY_HASH: str = pel.EMPTY_HASH


class CPLEmitter:
    """Emits CPL v0.2 provenance records with sensible defaults."""

    def __init__(
        self,
        default_environment: ExecutionEnvironment = ExecutionEnvironment.LOCAL,
    ) -> None:
        """
        Initialize the emitter.

        Args:
            default_environment: The execution environment used when
                :meth:`emit` is called without one.
        """
        self.default_environment = default_environment
        self._records: List[CPLRecord] = []

    def emit(
        self,
        producer_type: Union[ProducerType, str],
        producer_id: str,
        operation: Union[Operation, str],
        content: Union[str, bytes],
        producer_version: str = "unknown",
        execution_environment: Optional[Union[ExecutionEnvironment, str]] = None,
        parameters: Optional[Union[Dict[str, Any], Parameters]] = None,
        description: Optional[str] = None,
        input_refs: Optional[Sequence[InputRef]] = None,
        parent_records: Optional[Sequence[CPLRecord]] = None,
        models_used: Optional[Sequence[str]] = None,
        tools_invoked: Optional[Sequence[str]] = None,
        memory_sources: Optional[Sequence[str]] = None,
        datasets: Optional[Sequence[str]] = None,
        planning_docs: Optional[Sequence[str]] = None,
        system_prompt: Optional[str] = None,
        input_prompt: Optional[str] = None,
        prompt_hash_key: Optional[bytes] = None,
        hash_key_id: Optional[str] = None,
        provider_refs: Optional[Sequence[ProviderRef]] = None,
        extensions: Optional[Dict[str, Any]] = None,
        record_id: Optional[str] = None,
        timestamp_utc: Optional[str] = None,
        signer: Optional[Any] = None,
    ) -> CPLRecord:
        """
        Emit a new CPL record.

        Args:
            producer_type: Type of producer (enum member or string; extension
                values are allowed).
            producer_id: Identifier of the producer.
            operation: The transformation (enum member or string; extension
                values are allowed).
            content: The output content, hashed and not stored.
            producer_version: Version of the producer.
            execution_environment: Where execution occurred (defaults to the
                emitter default).
            parameters: The model parameters, stored exactly as given and
                covered by ``parameters_hash``.
            description: Human-readable description of the transformation.
            input_refs: References to inputs, following the parent references.
            parent_records: Parent records, each referenced as ``cpl_record``.
            models_used: Models that contributed.
            tools_invoked: Tools that were called.
            memory_sources: Memory systems accessed.
            datasets: Datasets that were used.
            planning_docs: Planning documents that were used.
            system_prompt: System prompt (only its hash is stored).
            input_prompt: User input prompt (only its hash is stored).
            prompt_hash_key: HMAC key for the prompt hashes (PEL 3.6); must be
                given together with ``hash_key_id``.
            hash_key_id: Identifier of ``prompt_hash_key``; must be given
                together with it.
            provider_refs: External provider references for log correlation.
            extensions: Extension object (CPL 3.9).
            record_id: Fixed record id (defaults to a fresh v4 UUID).
            timestamp_utc: Fixed creation time (defaults to now).
            signer: Optional signer, such as :class:`hornet_cpl.signing.Signer`:
                any object with ``signature_for(record_dict)`` returning the
                signature object; the block is attached to the record (the
                ``record_hash`` does not change).

        Returns:
            The new :class:`CPLRecord`.

        Raises:
            hornet_cpl.types.CPLRecordError: for a bad vocabulary value,
                ``record_id``, ``timestamp_utc`` or ``extensions``, for
                duplicate ``(ref_type, ref_id)`` pairs, or for any other
                violation of the record model (the first error finding of
                :func:`hornet_cpl.validator.check_record_model`, for example
                a ``parameters`` member outside CPL 3.4), or for a *signer*
                given with the ``chained-only`` profile (CPL 3.14); raised
                before the record is signed, so nothing invalid is emitted.
            ValueError: when ``prompt_hash_key`` and ``hash_key_id`` are not
                given together.
        """
        pt = coerce_enum(producer_type, ProducerType, True, "/origin/producer_type")
        op = coerce_enum(operation, Operation, True, "/transformation/operation")
        env = (
            self.default_environment
            if execution_environment is None
            else coerce_enum(
                execution_environment,
                ExecutionEnvironment,
                False,
                "/origin/execution_environment",
            )
        )

        if parameters is None:
            params_dict: Optional[Dict[str, Any]] = None
            parameters_hash = pel.EMPTY_HASH
        elif isinstance(parameters, Parameters):
            params_dict = parameters.to_dict()
            parameters_hash = pel.parameters_hash(params_dict)
        else:
            params_dict = copy.deepcopy(parameters)
            parameters_hash = pel.parameters_hash(params_dict)

        hash_alg: Optional[str] = None
        if prompt_hash_key is not None or hash_key_id is not None:
            if prompt_hash_key is None or hash_key_id is None:
                raise ValueError("prompt_hash_key and hash_key_id must be given together")
            hash_alg = "hmac-sha256"
        system_prompt_hash: Optional[str] = None
        if system_prompt is not None:
            system_prompt_hash = pel.prompt_hash(system_prompt, prompt_hash_key)
        input_hash: Optional[str] = None
        if input_prompt is not None:
            input_hash = pel.prompt_hash(input_prompt, prompt_hash_key)

        context: Optional[Context] = None
        if any(
            value is not None
            for value in (
                models_used,
                datasets,
                planning_docs,
                memory_sources,
                tools_invoked,
                provider_refs,
            )
        ):
            context = Context(
                models_used=tuple(models_used) if models_used is not None else None,
                datasets=tuple(datasets) if datasets is not None else None,
                planning_docs=tuple(planning_docs) if planning_docs is not None else None,
                memory_sources=tuple(memory_sources) if memory_sources is not None else None,
                tools_invoked=tuple(tools_invoked) if tools_invoked is not None else None,
                provider_refs=tuple(provider_refs) if provider_refs is not None else None,
            )

        record = CPLRecord.create(
            origin=Origin(
                producer_type=pt,
                producer_id=producer_id,
                producer_version=producer_version,
                execution_environment=env,
            ),
            transformation=Transformation(
                operation=op,
                parameters_hash=parameters_hash,
                parameters=params_dict,
                system_prompt_hash=system_prompt_hash,
                input_hash=input_hash,
                hash_alg=hash_alg,
                hash_key_id=hash_key_id,
                description=description,
            ),
            content=content,
            input_refs=tuple(input_refs) if input_refs is not None else None,
            context=context,
            parent_records=tuple(parent_records) if parent_records is not None else None,
            extensions=extensions,
            record_id=record_id,
            timestamp_utc=timestamp_utc,
            validate=True,
        )

        if signer is not None:
            if not callable(getattr(signer, "signature_for", None)):
                raise TypeError("signer must provide signature_for(record_dict)")
            profile = (extensions or {}).get("x-hcpl-profile")
            if isinstance(profile, dict) and profile.get("signing") == "chained-only":
                # CPL 3.14: a chained-only record carries no signature.
                raise CPLRecordError(
                    "invalid_field",
                    "/extensions/x-hcpl-profile/signing",
                    "a chained-only record must not be signed",
                )
            record = record.with_signature(signer.signature_for(record.to_dict()))

        self._records.append(record)
        return record

    def get_records(self) -> List[CPLRecord]:
        """Return a copy of all emitted records."""
        return list(self._records)

    def clear(self) -> None:
        """Forget all emitted records."""
        self._records.clear()
