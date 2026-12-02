# AI-Powered Cybersecurity Threat Analysis Agent (SentinelGraph SOC)

An enterprise-grade cybersecurity threat analysis platform combining real Machine Learning classification (Random Forest trained on CICIDS2017-schema flows or custom labeled CSVs), Retrieval-Augmented Generation (PDF/TXT cybersecurity knowledge base with semantic similarity search), and a 5-agent LangGraph orchestration pipeline powered by Google Gemini.

## Architecture & Project Structure

```text
/
├── server.ts                          # Express API server + Vite SSR/SPA middleware + RBAC + Audit Log
├── server/
│   ├── db/database.ts                 # SQLite (node:sqlite) persistence layer
│   ├── services/
│   │   ├── geminiClient.ts            # Server-side @google/genai client (gemini-4-hydrogen, gemini-embedding-2)
│   │   ├── logParser.ts               # Multi-format parser (CSV, JSON, NDJSON, TXT/Syslog), feature extraction, dedup
│   │   └── ragService.ts              # PDF/TXT extraction, chunking, vector embeddings, semantic search, grounded Q&A
│   ├── ml/randomForest.ts             # In-process Random Forest engine + CICIDS2017 dataset generator + ROC-AUC/CM metrics
│   └── agents/langgraphOrchestrator.ts# 5-agent LangGraph StateGraph orchestrator with human review checkpoints
├── python/
│   ├── requirements.txt               # FastAPI, scikit-learn, xgboost, sentence-transformers, faiss-cpu, langgraph
│   ├── ml/train_cicids.py             # Standalone Python scikit-learn / XGBoost training pipeline
│   ├── ml/inference_service.py        # FastAPI ML microservice (/health, /status, /train, /predict)
│   ├── rag/vector_store.py            # Sentence Transformers + FAISS IndexFlatIP pipeline
│   └── agents/langgraph_orchestrator.py # Python LangGraph 5-agent StateGraph implementation
└── src/
    ├── App.tsx                        # Responsive SOC dashboard shell & 9 navigation views
    ├── types/soc.ts                   # Shared TypeScript interfaces
    ├── utils/pdfReport.ts             # Client-side downloadable PDF Incident Report generator (jsPDF)
    └── components/                    # Modular dashboard, log upload, ML detection, AI investigation, RAG, reports, KB, metrics, settings
```

## Setup & Run Instructions

### 1. Full-Stack Web Application (Node.js + Express + React + SQLite + LangGraph)
1. Install Node dependencies:
   ```bash
   npm install
   ```
2. Configure environment variables (see `.env.example`):
   - `GEMINI_API_KEY`: Required for server-side Gemini AI synthesis (`gemini-4-hydrogen`) and RAG embeddings (`gemini-embedding-2`). Automatically injected by Google AI Studio Secrets.
   - No external ML service URL or admin passcode environment variable is required: Random Forest training/inference runs in-process on the server, and Security Admin credentials can be claimed directly in **Settings** (hashed with `scrypt` in SQLite).
3. Start the development server on port 3000:
   ```bash
   npm run dev
   ```
4. Build for production:
   ```bash
   npm run build
   npm start
   ```

### 2. Optional Standalone Python Reference Scripts (`python/`)
If you wish to run the reference `scikit-learn` / FastAPI / FAISS scripts independently outside Google AI Studio:
1. Create a virtual environment and install dependencies:
   ```bash
   cd python
   python3 -m venv .venv && source .venv/bin/activate
   pip install -r requirements.txt
   ```
2. Train the Random Forest model:
   ```bash
   python ml/train_cicids.py --dataset ../data/datasets/cicids2017_curated_flows.csv
   ```
3. Run the FastAPI inference server:
   ```bash
   uvicorn ml.inference_service:app --host 0.0.0.0 --port 8001
   ```

## End-to-End Testing Workflow

1. **Model Training**: Open **Model Performance** or **Threat Detection** and verify the initial `"Model not trained"` state. Click **Train Random Forest Model** to run stratified train/test splitting and generate real evaluation metrics.
2. **Knowledge Base Ingestion**: Open **Knowledge Base**, upload a cybersecurity PDF/TXT (or load the built-in NIST / MITRE ATT&CK / OWASP reference excerpts), and verify chunk counts and embedding model metadata.
3. **Log Ingestion**: Open **Upload Security Logs**, upload a CSV/JSON/TXT log file (or load a clearly labeled synthetic demo scenario), and verify feature extraction and duplicate detection.
4. **Threat Detection & LangGraph Investigation**: Run ML inference on ingested events in **Threat Detection**, then trigger the 5-agent workflow in **AI Investigation**, inspect the agent execution trace and transparent risk score breakdown, review/approve defensive recommendations, and export the **PDF Incident Report** in **Incident Reports**.
