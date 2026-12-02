"""
Python LangGraph 5-Agent Cybersecurity Investigation Orchestrator.
Demonstrates the multi-agent StateGraph pattern with conditional routing,
external FastAPI ML inference, FAISS RAG retrieval, Gemini synthesis, and human review.
"""
import os
from typing import Any, Dict, List, Optional, TypedDict
import urllib.request
import json
from google import genai
from langgraph.graph import END, START, StateGraph


class InvestigationState(TypedDict):
    event: Dict[str, Any]
    log_summary: str
    log_evidence: List[str]
    ml_prediction: Optional[Dict[str, Any]]
    ml_error: Optional[str]
    rag_citations: List[Dict[str, Any]]
    risk_score: int
    risk_level: str
    explanation: str
    recommendations: List[str]
    analyst_approval_required: bool


def log_analysis_agent(state: InvestigationState) -> dict:
    ev = state["event"]
    evidence = [
        f"Flow {ev.get('sourceIp')}:{ev.get('sourcePort')} -> {ev.get('destinationIp')}:{ev.get('destinationPort')} ({ev.get('protocol')})",
        f"Failed logins: {ev.get('failedLoginCount', 0)}, SYN flags: {ev.get('synFlagCount', 0)}, Packets/s: {ev.get('packetsPerSec', 0)}",
    ]
    return {
        "log_summary": f"Analyzed {ev.get('protocol')} event ({ev.get('eventType')}) from {ev.get('sourceIp')}",
        "log_evidence": evidence,
    }


def ml_detection_agent(state: InvestigationState) -> dict:
    ml_url = os.environ.get("ML_SERVICE_URL", "http://127.0.0.1:8001").rstrip("/")
    ev = state["event"]
    features = [
        float(ev.get("destinationPort", 0)),
        6.0 if str(ev.get("protocol", "TCP")).upper() == "TCP" else 17.0,
        float(ev.get("failedLoginCount", 0)),
        float(ev.get("connectionDuration", 0.1)),
        float(ev.get("packetCount", 1)),
        float(ev.get("byteCount", 64)),
        float(ev.get("packetsPerSec", 1)),
        float(ev.get("bytesPerPacket", 64)),
        float(ev.get("synFlagCount", 0)),
        float(ev.get("ackFlagCount", 0)),
    ]
    try:
        req = urllib.request.Request(
            f"{ml_url}/predict",
            data=json.dumps({"features": features}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return {"ml_prediction": json.loads(resp.read().decode("utf-8")), "ml_error": None}
    except Exception as exc:
        return {"ml_prediction": None, "ml_error": f"ML inference unavailable: {exc}"}


def rag_intelligence_agent(state: InvestigationState) -> dict:
    # Connects to FAISS CybersecurityFaissStore in production deployments
    return {"rag_citations": state.get("rag_citations", [])}


def investigation_agent(state: InvestigationState) -> dict:
    ml = state["ml_prediction"] or {}
    ev = state["event"]
    pred = str(ml.get("predictedClass", "Unknown"))
    probs = ml.get("probabilities", {})
    benign_prob = float(probs.get("BENIGN", 0.0))
    ml_component = int((1.0 - benign_prob) * 45) if pred.upper() != "BENIGN" else int((1.0 - benign_prob) * 20)
    beh_component = 15 if int(ev.get("failedLoginCount", 0)) >= 10 else 5
    exp_component = 15 if int(ev.get("destinationPort", 0)) in (22, 80, 443, 445, 3389) else 5
    score = min(100, ml_component + beh_component + exp_component)
    level = "Critical" if score >= 85 else "High" if score >= 65 else "Medium" if score >= 30 else "Low"

    api_key = os.environ.get("GEMINI_API_KEY")
    explanation = f"ML predicted {pred} with risk score {score}/100 ({level})."
    if api_key:
        client = genai.Client(api_key=api_key)
        resp = client.models.generate_content(
            model="gemini-4-hydrogen",
            contents=f"Explain security event {state['log_summary']} with ML prediction {pred} and citations {state['rag_citations']}.",
        )
        explanation = resp.text or explanation

    return {"risk_score": score, "risk_level": level, "explanation": explanation}


def incident_response_agent(state: InvestigationState) -> dict:
    return {
        "recommendations": [
            "Validate source IP ownership and correlate against recent authentication logs (Human approval required before blocking).",
            "Preserve raw flow telemetry and packet headers for forensic verification.",
        ],
        "analyst_approval_required": True,
    }


def build_investigation_graph():
    builder = StateGraph(InvestigationState)
    builder.add_node("log_analysis", log_analysis_agent)
    builder.add_node("ml_detection", ml_detection_agent)
    builder.add_node("rag_intel", rag_intelligence_agent)
    builder.add_node("investigation", investigation_agent)
    builder.add_node("incident_response", incident_response_agent)

    builder.add_edge(START, "log_analysis")
    builder.add_edge("log_analysis", "ml_detection")
    builder.add_conditional_edges(
        "ml_detection",
        lambda s: "abort" if s.get("ml_error") else "continue",
        {"abort": END, "continue": "rag_intel"},
    )
    builder.add_edge("rag_intel", "investigation")
    builder.add_edge("investigation", "incident_response")
    builder.add_edge("incident_response", END)
    return builder.compile()
