### Refactoring Rules for Karapace

- 1) Boundary refactors: translate vendor errors at edges
  - Ensure all third-party exceptions are converted to project/domain exceptions at module boundaries; keep call sites clean and stable.
```40:66:src/karapace/core/kafka/common.py
def translate_from_kafkaerror(error: KafkaError) -> Exception:
    code = error.code()
    if code in (
        KafkaError._NOENT,
        KafkaError._UNKNOWN_PARTITION,
        KafkaError._UNKNOWN_TOPIC,
    ):
        return UnknownTopicOrPartitionError()
    if code == KafkaError._TIMED_OUT:
        return KafkaTimeoutError()
    if code == KafkaError._STATE:
        return IllegalStateError()
    if code == KafkaError._RESOLVE:
        return KafkaUnavailableError()
    return for_code(code)
```

- 2) Centralize client configuration behind typed adapters
  - Use a shared mixin and a TypedDict config to standardize connection setup and enable safe, local refactors without ripple effects.
```116:122:src/karapace/core/kafka/common.py
class _KafkaConfigMixin:
    """A mixin-class for Kafka client initialization.
    ...
    extract configuration, initialization and connection verification.
    """
```
```86:94:src/karapace/core/kafka/common.py
class KafkaClientParams(TypedDict, total=False):
    acks: int | None
    client_id: str | None
    connections_max_idle_ms: int | None
```

- 3) Exception taxonomy and single handling path
  - Define a clear exception map and funnel handling through one component (location-aware), keeping call sites free of branching error logic.
```26:47:src/karapace/core/kafka_error_handler.py
class KafkaErrorHandler:
    def __init__(self, config: Config) -> None:
        self.schema_reader_strict_mode: bool = config.kafka_schema_reader_strict_mode
        self.retriable_errors_silenced: bool = config.kafka_retriable_errors_silenced
    ...
    def handle_error(self, location: KafkaErrorLocation, error: BaseException) -> None:
        return getattr(self, f"handle_{location.lower()}_error")(error=error)
```

- 4) Naming and module organization conventions
  - Adopt PascalCase for classes (e.g., `SchemaCoordinator`, `KafkaAdminClient`), snake_case for functions (e.g., `_handle_msg_schema`), and group modules by responsibility (e.g., `core/kafka/*`, `core/coordinator/*`) to make refactors predictable.

- 5) Modern typing everywhere (Python ≥3.10)
  - Use precise types (`Final`, `TypedDict`, `Protocol`, `Enum`, `dataclass`) and explicit return types to shrink refactor blast radius.
```100:107:src/karapace/core/coordinator/schema_coordinator.py
@default_dataclass
class SchemaCoordinatorStatus:
    is_primary: bool | None
    is_primary_eligible: bool
    primary_url: str | None
    is_running: bool
    group_generation_id: int
```

- 6) Value objects and explicit types over raw containers
  - Use Pydantic models when runtime validation/serialization is needed; otherwise prefer dataclasses for small aggregates and messages.
  - Prefer dataclasses over TypedDicts, namedtuples, and plain dicts/tuples for internal data structures.
  - For types used in public functions and interfaces, define a purpose-revealing type alias (e.g., `UserId`, `SchemaVersion`) when the parameter's meaning can be named.
  - Cross boundaries as JSON only at the edges(public REST API response/request), not internally.
  - **Avoid tuples in favor of dataclasses or Pydantic objects**, especially in parameterized tests and function arguments. Named fields improve readability, enable IDE autocomplete, and make refactoring safer.
    - **Bad**: `@pytest.mark.parametrize("input,expected", [(1, "one"), (2, "two")])` — tuple unpacking is fragile and unclear
    - **Good**: `@pytest.mark.parametrize("testcase", [TestCase(input=1, expected="one"), TestCase(input=2, expected="two")])` — self-documenting with named fields
    - **Bad**: `def process(data: tuple[str, int, bool]) -> Result:` — forces positional access like `data[0]`, `data[1]`
    - **Good**: `def process(data: InputData) -> Result:` — use `data.name`, `data.count` with type safety

- 7) Document behavior and rationale near code
  - Brief, high-signal docstrings for public functions/classes; document invariants and legacy constraints rather than restating code.
```51:61:src/karapace/core/schema_models.py
def parse_jsonschema_definition(schema_definition: str) -> Draft7Validator:
    """Parses and validates `schema_definition`.
    Raises:
        SchemaError: If `schema_definition` is not a valid Draft7 schema.
    """
    schema = json_decode(schema_definition)
    Draft7Validator.check_schema(schema)  # type: ignore[arg-type]
    return Draft7Validator(schema)  # type: ignore[arg-type]
```

- 8) Logging: consistent levels and actionable messages
  - Use module-level `LOG`; prefer warnings for consumer-tolerable issues and errors for operator action; include identifiers (offsets, subjects) for triage.
```615:624:tests/unit/test_schema_reader.py
with caplog.at_level(logging.WARNING, logger="karapace.core.schema_reader"):
    with pytest.raises(test_case.expected_error):
        schema_reader.handle_messages()
    assert schema_reader.offset == 1
    assert not schema_reader.ready()
    for log in caplog.records:
        assert log.name == "karapace.core.schema_reader"
        assert log.levelname == "WARNING"
        assert log.message == test_case.expected_log_message
```

- 9) Test-driven guardrails with parameterized scenarios
  - Encode edge cases and invariants with `@pytest.mark.parametrize`; keep refactors safe by pinning readiness, health, and error-handling behavior.
```98:106:tests/unit/test_schema_reader.py
@pytest.mark.parametrize(
    "testcase",
    [
        ReadinessTestCase(
            test_name="Empty schemas topic",
            cur_offset=OFFSET_EMPTY,
            end_offset=0,
            expected=True,
        ),
```

- 10) Stable interfaces and ABCs for persistence/IO seams
  - Define/refactor behind abstract contracts (e.g., `KarapaceDatabase`) so storage/transport changes don’t leak; evolve implementations, not interfaces.
```29:41:src/karapace/core/in_memory_database.py
class KarapaceDatabase(ABC):
    @abstractmethod
    def get_schema_id(self, new_schema: TypedSchema) -> SchemaId:
        pass
    ...
    @abstractmethod
    def insert_subject(self, *, subject: Subject) -> None:
        pass
```

- 11) Reasonable function and file size
  - Keep functions/methods focused (target ≤80–120 lines); extract private helpers when logic branches.
  - Typical modules should remain within ≤500 lines. When a module approaches this limit, split by responsibility (e.g., `oidc/token_validator.py`, `oidc/jwks_client.py`).
  - Aggregator modules (e.g., package `__init__.py` re-exporting public APIs or transitional wiring) may temporarily exceed 500 lines during migrations. Hard caps:
    - Preferred cap: ≤600 lines
    - Transitional cap for aggregators only: ≤800 lines with a follow-up task in `TASK.md` to reduce size
  - Avoid single classes > ~300 lines of implementation logic—extract collaborators.
```39:49:src/karapace/core/schema_models.py
def parse_avro_schema_definition(s: str, validate_enum_symbols: bool = True, validate_names: bool = True) -> AvroSchema:
    """Compatibility function with Avro which ignores trailing data in JSON
    strings.
    """
    json_data = json_decode(s)
    return avro_parse(json_encode(json_data), validate_enum_symbols=validate_enum_symbols, validate_names=validate_names)
```
```51:61:src/karapace/core/schema_models.py
def parse_jsonschema_definition(schema_definition: str) -> Draft7Validator:
    """Parses and validates `schema_definition`.
    Raises:
        SchemaError: If `schema_definition` is not a valid Draft7 schema.
    """
    schema = json_decode(schema_definition)
    Draft7Validator.check_schema(schema)  # type: ignore[arg-type]
    return Draft7Validator(schema)  # type: ignore[arg-type]
```

- 12) Continuous test coverage during refactoring
  - After introducing each new entity, class, or file, immediately write unit tests covering the new functionality; run tests to verify correctness before proceeding. Only remove old tests when new tests fully cover the same functionality—never leave gaps in coverage during transitions.
  - **Workflow**: New file/class → Write unit tests → Run tests → Verify passing → Continue refactoring
  - **Migration rule**: Old test removal requires equivalent or better coverage in new tests; prove coverage equivalence before deletion.

- 13) Catch specific exceptions, not broad ones
  - Avoid broad exception handlers like `except Exception as e:`; catch specific exceptions (e.g., `CircuitBreakerError`, `KafkaTimeoutError`, `ValidationError`) to make error handling explicit and prevent masking unexpected failures.
  - **Bad**: `except Exception as e:` — hides all errors, including programming mistakes
  - **Good**: `except CircuitBreakerError as e:` — handles only the expected failure mode
  - If multiple exceptions need the same handling, list them explicitly: `except (CircuitBreakerError, TimeoutError) as e:`

- 14) Always include copyright header with current year
  - Every new file must start with a copyright header using the current year. Use the standard Karapace format:
```python
"""
Copyright (c) 2025 Aiven Ltd
See LICENSE for details
"""
```
  - Update the year when significantly refactoring or rewriting existing files (e.g., `Copyright (c) 2023-2025 Aiven Ltd`).

- 15) Unreachable code: remove or make reachable and cover with tests
  - During refactors, actively look for unreachable code paths (e.g., guards after unconditional returns/raises, dead branches after `raise`, code after `return`).
  - For each unreachable section, choose ONE:
    - Delete and simplify control flow (preferred). Update tests accordingly.
    - Or make the code path reachable by adjusting call sites/contracts—then add a focused unit test that exercises it.
  - Do not keep unreachable code “for future use”. If a future use-case is planned, add a TODO item in `TASK.md` under “Discovered During Work” with rationale and timeline.
  - Example: a `None`-guard in a validator that can never be `None` due to caller guarantees should be removed; alternatively, relax the validator signature to accept Optional and add a test that passes `None`.
