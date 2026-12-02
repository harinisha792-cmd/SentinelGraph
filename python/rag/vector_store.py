"""
Python RAG Vector Store using Sentence Transformers and FAISS.
Supports PDF and TXT document extraction, overlapping chunking, dense embeddings,
FAISS IndexFlatIP semantic similarity search, and page-level metadata preservation.
"""
import os
from dataclasses import dataclass
from typing import List
import faiss
import numpy as np
from pypdf import PdfReader
from sentence_transformers import SentenceTransformer


@dataclass
class DocumentChunk:
    document_name: str
    page_number: int
    chunk_index: int
    content: str


class CybersecurityFaissStore:
    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        self.model = SentenceTransformer(model_name)
        self.dimension = self.model.get_sentence_embedding_dimension()
        self.index = faiss.IndexFlatIP(self.dimension)
        self.chunks: List[DocumentChunk] = []

    def _chunk_text(self, text: str, max_chars: int = 750, overlap: int = 120) -> List[str]:
        cleaned = " ".join(text.split())
        if not cleaned:
            return []
        if len(cleaned) <= max_chars:
            return [cleaned]
        out: List[str] = []
        start = 0
        while start < len(cleaned):
            end = min(len(cleaned), start + max_chars)
            out.append(cleaned[start:end].strip())
            if end >= len(cleaned):
                break
            start = max(start + 1, end - overlap)
        return out

    def ingest_file(self, filepath: str) -> int:
        filename = os.path.basename(filepath)
        extracted_pages: List[tuple[int, str]] = []
        if filename.lower().endswith(".pdf"):
            reader = PdfReader(filepath)
            for idx, page in enumerate(reader.pages, start=1):
                extracted_pages.append((idx, page.extract_text() or ""))
        else:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                extracted_pages.append((1, f.read()))

        new_chunks: List[DocumentChunk] = []
        chunk_idx = 0
        for page_num, page_text in extracted_pages:
            for piece in self._chunk_text(page_text):
                new_chunks.append(
                    DocumentChunk(
                        document_name=filename,
                        page_number=page_num,
                        chunk_index=chunk_idx,
                        content=piece,
                    )
                )
                chunk_idx += 1

        if not new_chunks:
            return 0

        embeddings = self.model.encode([c.content for c in new_chunks], normalize_embeddings=True)
        self.index.add(np.asarray(embeddings, dtype=np.float32))
        self.chunks.extend(new_chunks)
        return len(new_chunks)

    def search(self, query: str, top_k: int = 4) -> List[dict]:
        if self.index.ntotal == 0:
            return []
        q_vec = self.model.encode([query], normalize_embeddings=True)
        scores, indices = self.index.search(np.asarray(q_vec, dtype=np.float32), min(top_k, self.index.ntotal))
        results = []
        for score, idx in zip(scores[0], indices[0]):
            if idx < 0:
                continue
            chunk = self.chunks[idx]
            results.append(
                {
                    "documentName": chunk.document_name,
                    "pageNumber": chunk.page_number,
                    "chunkIndex": chunk.chunk_index,
                    "excerpt": chunk.content,
                    "similarityScore": round(float(score), 4),
                }
            )
        return results
