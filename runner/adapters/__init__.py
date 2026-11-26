from .base_adapter import BaseAdapter
from .bedrock_adapter import BedrockAdapter
from .kiro_adapter import KiroAdapter
from .test_adapter import TestAdapter

REGISTRY: dict[str, type[BaseAdapter]] = {
    "bedrock": BedrockAdapter,
    "kiro": KiroAdapter,
    "test": TestAdapter,
}


def get_adapter(name: str) -> BaseAdapter:
    cls = REGISTRY.get(name)
    if cls is None:
        raise ValueError(f"Unknown adapter '{name}'. Available: {list(REGISTRY)}")
    return cls()
