"""Processing transformations specific to the Elasticsearch backends."""

from dataclasses import dataclass
from typing import ClassVar, Dict, FrozenSet, Optional

from sigma.exceptions import SigmaConfigurationError
from sigma.processing.transformations import transformations as pysigma_transformations
from sigma.processing.transformations.base import DetectionItemTransformation
from sigma.rule import SigmaDetectionItem
from sigma.conversion.state import ConversionState

# Pipeline state key that holds the mapping of field names to Elasticsearch field types.
ELASTIC_FIELD_TYPES_STATE_KEY = "elastic_field_types"

# Field types that store the whole value as one term and are matched exactly.
ELASTIC_EXACT_TYPES: FrozenSet[str] = frozenset(
    {"keyword", "constant_keyword", "wildcard"}
)
# Field types whose values are analyzed (split into terms) at index time.
ELASTIC_ANALYZED_TYPES: FrozenSet[str] = frozenset({"text", "match_only_text"})
ELASTIC_FIELD_TYPES: FrozenSet[str] = ELASTIC_EXACT_TYPES | ELASTIC_ANALYZED_TYPES


def get_elastic_field_type(
    field: Optional[str], state: ConversionState
) -> Optional[str]:
    """Elasticsearch field type set with set_elastic_type for a field, None if not set."""
    if field is None:
        return None
    field_types: Dict[str, str] = state.processing_state.get(
        ELASTIC_FIELD_TYPES_STATE_KEY, {}
    )
    return field_types.get(field)


@dataclass
class SetElasticTypeTransformation(DetectionItemTransformation):
    """
    Declare the Elasticsearch mapping type of fields so the backend can generate a query that
    matches this field type. Supported types are keyword, constant_keyword, wildcard, text and
    match_only_text.

    The type is set for the fields of all detection items that match the field name conditions of
    the processing item (all fields if there are none). Field names are taken as they are when the
    transformation is applied, so it must run after all field name mappings.
    """

    elastic_type: str

    supported_types: ClassVar[FrozenSet[str]] = ELASTIC_FIELD_TYPES

    def __post_init__(self):
        if self.elastic_type not in self.supported_types:
            raise SigmaConfigurationError(
                f"Unsupported Elasticsearch field type '{self.elastic_type}' in set_elastic_type, "
                f"supported are: {', '.join(sorted(self.supported_types))}"
            )

    def apply_detection_item(self, detection_item: SigmaDetectionItem) -> None:
        field = detection_item.field
        if field is None or self._pipeline is None:
            return None
        if self.processing_item is None or self.processing_item.match_field_name(field):
            self._pipeline.state.setdefault(ELASTIC_FIELD_TYPES_STATE_KEY, {})[
                field
            ] = self.elastic_type
            self.processing_item_applied(detection_item)
        return None


# Make the transformation available in YAML processing pipelines as "set_elastic_type".
pysigma_transformations.setdefault("set_elastic_type", SetElasticTypeTransformation)
