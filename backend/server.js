const express = require("express");
const cors = require("cors");

const { analyzeContract } = require("./analyzer");
const { connectDatabase, isDatabaseReady } = require("./db");
const AnalysisReport = require("./models/AnalysisReport");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json({ limit: "2mb" }));

app.get("/api/health", async (_req, res) => {
  res.json({
    ok: true,
    service: "smart-contract-risk-analyzer",
    database: isDatabaseReady() ? "connected" : "offline",
    timestamp: new Date().toISOString(),
  });
});

app.post("/api/analyze", async (req, res) => {
  try {
    const { sourceCode = "", contractName = "" } = req.body || {};

    if (!String(sourceCode).trim()) {
      return res.status(400).json({
        message: "Please provide Solidity source code to analyze.",
      });
    }

    const report = analyzeContract(sourceCode);
    const payload = {
      ...report,
      summary: {
        ...report.summary,
        contractName: contractName || report.summary.contractName,
      },
    };

    if (AnalysisReport && AnalysisReport.isReady()) {
      await AnalysisReport.create({
        contractName: payload.summary.contractName,
        sourceCode,
        riskLevel: payload.summary.riskLevel,
        mainConcerns: payload.summary.mainConcerns,
        issues: payload.issues,
        plainEnglishExplanation: payload.plainEnglishExplanation,
        trustAssessment: payload.trustAssessment,
        metadata: payload.metadata,
      });
    }

    return res.json(payload);
  } catch (error) {
    return res.status(500).json({
      message: "Failed to analyze contract.",
      error: error.message,
    });
  }
});

app.get("/api/reports", async (_req, res) => {
  try {
    if (!AnalysisReport || !AnalysisReport.isReady()) {
      return res.json([]);
    }

    const reports = await AnalysisReport.find({})
      .sort({ createdAt: -1 })
      .limit(20)
      .lean();

    return res.json(reports);
  } catch (error) {
    return res.status(500).json({
      message: "Failed to fetch saved reports.",
      error: error.message,
    });
  }
});

async function startServer() {
  await connectDatabase();

  app.listen(PORT, () => {
    console.log(`Backend running on http://localhost:${PORT}`);
  });
}

startServer().catch((error) => {
  console.error("Server startup failed:", error.message);
  process.exit(1);
});
