from pathlib import Path
from typing import Any
import argparse
import json
import os

import chromadb

import logging

logger = logging.getLogger(__name__)


class collectionHandler:
    def __init__(self, db_path: Path, collection_name: str = "cpp_local_source"):
        self.db_path = Path(db_path)
        self.collection_name = collection_name
        self.client = chromadb.PersistentClient(path=str(self.db_path))
        self.collection = self.client.get_or_create_collection(name=self.collection_name)

    def get_collection_overview(self, sample_limit: int = 5) -> dict[str, Any]:
        total_count = self.collection.count()
        sample = self.collection.peek(limit=sample_limit)

        return {
            "db_path": str(self.db_path),
            "collection_name": self.collection_name,
            "total_count": total_count,
            "sample_ids": sample.get("ids", []),
            "sample_metadatas": sample.get("metadatas", []),
            "sample_documents": sample.get("documents", []),
        }

    def get_file_stats(self, source_file: str, limit: int = 20) -> dict[str, Any]:
        file_name = os.path.basename(source_file)

        rows = self.collection.get(
            where={"file_name": file_name},
            include=["metadatas"],
            limit=limit,
        )

        ids = rows.get("ids", []) if rows else []
        metadatas = rows.get("metadatas", []) if rows else []

        return {
            "source_file": source_file,
            "file_name": file_name,
            "matched_rows": len(ids),
            "ids": ids,
            "metadatas": metadatas,
        }

    def run_query_probe(self, query_text: str, source_file: str | None = None, n_results: int = 5) -> dict[str, Any]:
        query_args: dict[str, Any] = {
            "query_texts": [query_text],
            "n_results": n_results,
        }

        if source_file:
            query_args["where"] = {"file_name": os.path.basename(source_file)}

        result = self.collection.query(**query_args)
        return {
            "query_text": query_text,
            "source_file": source_file,
            "ids": result.get("ids", []),
            "distances": result.get("distances", []),
            "metadatas": result.get("metadatas", []),
            "documents": result.get("documents", []),
        }



def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect ChromaDB collection for indexed C/C++ functions.")
    parser.add_argument("--db-path", required=True, help="Path to ChromaDB directory")
    parser.add_argument("--collection", default="cpp_local_source", help="Collection name")
    parser.add_argument("--source-file", default=None, help="Source file path to inspect by basename")
    parser.add_argument("--query", default=None, help="Function token/signature to probe")
    parser.add_argument("--sample-limit", type=int, default=5, help="Peek sample size")
    parser.add_argument("--file-limit", type=int, default=20, help="Max rows when inspecting a file")
    parser.add_argument("--n-results", type=int, default=5, help="Top query results")
    return parser


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")
    args = build_argument_parser().parse_args()

    inspector = collectionHandler(
        db_path=Path(args.db_path),
        collection_name=args.collection,
    )

    overview = inspector.get_collection_overview(sample_limit=args.sample_limit)
    print("=== Collection Overview ===")
    print(json.dumps(overview, indent=2, default=str))

    if args.source_file:
        file_stats = inspector.get_file_stats(source_file=args.source_file, limit=args.file_limit)
        print("\n=== File Stats ===")
        print(json.dumps(file_stats, indent=2, default=str))

    if args.query:
        probe = inspector.run_query_probe(
            query_text=args.query,
            source_file=args.source_file,
            n_results=args.n_results,
        )
        print("\n=== Query Probe ===")
        print(json.dumps(probe, indent=2, default=str))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
