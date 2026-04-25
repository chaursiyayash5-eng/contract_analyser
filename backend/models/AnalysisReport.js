const { getMongoose, isDatabaseReady } = require("../db");

const mongoose = getMongoose();

if (!mongoose) {
  module.exports = null;
} else {
  const issueSchema = new mongoose.Schema(
    {
      name: String,
      severity: String,
      explanation: String,
      impact: String,
      fix: String,
      evidence: [String],
    },
    { _id: false }
  );

  const analysisReportSchema = new mongoose.Schema(
    {
      contractName: {
        type: String,
        default: "Unknown Contract",
      },
      sourceCode: {
        type: String,
        required: true,
      },
      riskLevel: {
        type: String,
        enum: ["Low", "Medium", "High", "Critical"],
        required: true,
      },
      mainConcerns: [String],
      issues: [issueSchema],
      plainEnglishExplanation: String,
      trustAssessment: String,
      metadata: {
        lineCount: Number,
        functionCount: Number,
        contractCount: Number,
        scannedAt: String,
        uncertain: String,
      },
    },
    {
      timestamps: true,
    }
  );

  analysisReportSchema.statics.isReady = function isReady() {
    return isDatabaseReady();
  };

  module.exports =
    mongoose.models.AnalysisReport ||
    mongoose.model("AnalysisReport", analysisReportSchema);
}
