import { jsPDF } from 'jspdf';
import type { IncidentReport } from '../types/soc';

export function downloadIncidentPdf(incident: IncidentReport): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 44;
  const maxLineWidth = pageWidth - margin * 2;
  let y = 48;

  const ensureSpace = (needed = 40) => {
    if (y + needed > doc.internal.pageSize.getHeight() - 48) {
      doc.addPage();
      y = 48;
    }
  };

  const addHeading = (text: string) => {
    ensureSpace(32);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text(text, margin, y);
    y += 16;
  };

  const addBody = (text: string, fontSize = 9.5, muted = false) => {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(fontSize);
    doc.setTextColor(muted ? 80 : 30, muted ? 90 : 41, muted ? 105 : 59);
    const lines = doc.splitTextToSize(text, maxLineWidth) as string[];
    for (const line of lines) {
      ensureSpace(14);
      doc.text(line, margin, y);
      y += 13;
    }
    y += 4;
  };

  // Header Banner
  doc.setFillColor(7, 13, 26);
  doc.rect(0, 0, pageWidth, 86, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.setTextColor(255, 255, 255);
  doc.text('AI CYBERSECURITY INCIDENT INVESTIGATION REPORT', margin, 36);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Incident ID: ${incident.incidentCode}  |  Generated: ${new Date(incident.createdAt).toUTCString()}`,
    margin,
    56
  );
  doc.text(
    `Data Origin: ${incident.isSynthetic ? 'SYNTHETIC DEMO DATA' : 'USER UPLOADED TELEMETRY'}  |  Analyst Status: ${incident.analystStatus.toUpperCase()}`,
    margin,
    71
  );

  y = 112;

  addHeading('1. Executive Summary & Risk Assessment');
  addBody(`Event Description: ${incident.eventDescription}`);
  addBody(
    `ML Predicted Threat Category: ${incident.predictedThreatCategory} (Model: ${incident.mlModelVersion}) | Risk Score: ${incident.riskScore}/100 (${incident.riskLevel})`
  );
  addBody(
    `Risk Score Breakdown: ML Weight ${incident.riskBreakdown.mlThreatComponent}/45 + Behavioral Anomalies ${incident.riskBreakdown.behavioralAnomalyComponent}/35 + Exposure Context ${incident.riskBreakdown.serviceExposureComponent}/20`
  );

  addHeading('2. ML Class Probability Distribution');
  const probText = Object.entries(incident.mlProbabilities)
    .sort((a, b) => b[1] - a[1])
    .map(([cls, p]) => `${cls}: ${(p * 100).toFixed(1)}%`)
    .join('   |   ');
  addBody(probText);

  addHeading('3. Security Log Evidence');
  for (const item of incident.logEvidence) {
    addBody(`- ${item}`);
  }

  addHeading('4. Gemini Investigation Explanation & Possible Impact');
  addBody(incident.investigationExplanation);
  addBody(`Possible Impact: ${incident.possibleImpact}`);

  addHeading('5. Grounded Threat Intelligence Citations (RAG)');
  if (incident.ragCitations.length === 0) {
    addBody('No matching documents in Knowledge Base exceeded the similarity threshold.', 9.5, true);
  } else {
    for (const cit of incident.ragCitations) {
      addBody(
        `[${cit.documentName}, Page ${cit.pageNumber} | Similarity: ${(cit.similarityScore * 100).toFixed(1)}%]\n"${cit.excerpt.slice(0, 320)}${cit.excerpt.length > 320 ? '...' : ''}"`
      );
    }
  }

  addHeading('6. Defensive Recommendations (Human Approval Required)');
  for (const rec of incident.defensiveRecommendations) {
    const approvalTag = rec.approved ? '[APPROVED]' : rec.requiresHumanApproval ? '[PENDING HUMAN APPROVAL]' : '[ADVISORY]';
    addBody(`${approvalTag} ${rec.title}: ${rec.description} (Source: ${rec.citation})`);
  }

  if (incident.analystNotes) {
    addHeading('7. Analyst Review Notes');
    addBody(`${incident.analystNotes} (${incident.reviewedBy || 'Analyst'} at ${incident.reviewedAt || ''})`);
  }

  doc.save(`${incident.incidentCode}_Investigation_Report.pdf`);
}
