import { useState } from "react";
import "./App.css";

const API_BASE_URL = import.meta.env.VITE_API_URL || "http://localhost:5000";

const sampleContract = `pragma solidity ^0.8.20;

contract RiskyToken {
    address public owner;
    mapping(address => bool) public blacklist;
    uint256 public fee;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setFee(uint256 newFee) external onlyOwner {
        fee = newFee;
    }

    function setBlacklist(address user, bool blocked) external onlyOwner {
        blacklist[user] = blocked;
    }

    function withdraw() external onlyOwner {
        payable(owner).transfer(address(this).balance);
    }

    function mint(address to, uint256 amount) external onlyOwner {}
}`;

const severityTone = {
  Low: "low",
  Medium: "medium",
  High: "high",
  Critical: "critical",
};

function App() {
  const [contractName, setContractName] = useState("");
  const [sourceCode, setSourceCode] = useState(sampleContract);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleAnalyze(event) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const response = await fetch(`${API_BASE_URL}/api/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          contractName,
          sourceCode,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || "Analysis failed.");
      }

      setReport(data);
    } catch (requestError) {
      setError(requestError.message);
      setReport(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="shell">
      <header className="hero-panel">
        <div className="hero-copy">
          <p className="eyebrow">MERN Smart Contract Scanner</p>
          <h1>Paste Solidity code and get a plain-English risk review.</h1>
          <p className="hero-text">
            This app checks for common exploit patterns, admin backdoors,
            rug-pull mechanics, fee traps, minting powers, and rule-changing
            controls that normal users should understand before touching a
            contract.
          </p>
        </div>

        <div className="hero-stats">
          <div className="stat-card">
            <span className="stat-label">Checks included</span>
            <strong>Reentrancy, access control, rug pulls, fees</strong>
          </div>
          <div className="stat-card">
            <span className="stat-label">Audience</span>
            <strong>Technical and non-technical users</strong>
          </div>
          <div className="stat-card">
            <span className="stat-label">Output</span>
            <strong>Summary, issues, plain English, trust verdict</strong>
          </div>
        </div>
      </header>

      <main className="workspace">
        <section className="composer-panel">
          <form className="scan-form" onSubmit={handleAnalyze}>
            <div className="field-row">
              <label htmlFor="contractName">Contract Name</label>
              <input
                id="contractName"
                type="text"
                placeholder="Optional name override"
                value={contractName}
                onChange={(event) => setContractName(event.target.value)}
              />
            </div>

            <div className="field-row">
              <label htmlFor="sourceCode">Smart Contract Source</label>
              <textarea
                id="sourceCode"
                value={sourceCode}
                onChange={(event) => setSourceCode(event.target.value)}
                placeholder="Paste Solidity source here..."
                rows={22}
              />
            </div>

            <div className="actions">
              <button type="submit" disabled={loading}>
                {loading ? "Scanning contract..." : "Analyze Contract"}
              </button>
              <button
                type="button"
                className="ghost"
                onClick={() => {
                  setSourceCode(sampleContract);
                  setContractName("RiskyToken");
                }}
              >
                Load Sample
              </button>
            </div>

            {error ? <p className="error-banner">{error}</p> : null}
          </form>
        </section>

        <section className="results-panel">
          {!report ? (
            <div className="empty-state">
              <p className="eyebrow">Waiting for scan</p>
              <h2>Your structured report will appear here.</h2>
              <p>
                The backend returns a full security review with severity,
                impact, fix guidance, and a beginner-friendly explanation.
              </p>
            </div>
          ) : (
            <>
              <article className="summary-card">
                <div>
                  <p className="section-tag">Summary</p>
                  <h2>{report.summary.contractName}</h2>
                </div>
                <div
                  className={`risk-pill ${
                    severityTone[report.summary.riskLevel] || "medium"
                  }`}
                >
                  Risk Level: {report.summary.riskLevel}
                </div>
                <div className="concern-grid">
                  <div className="concern-box">
                    <span>Main Concerns</span>
                    <strong>
                      {report.summary.mainConcerns.length
                        ? report.summary.mainConcerns.join(", ")
                        : "No major red flags detected"}
                    </strong>
                  </div>
                  <div className="concern-box">
                    <span>Issues Found</span>
                    <strong>{report.summary.issueCount}</strong>
                  </div>
                </div>
              </article>

              <article className="issues-card">
                <p className="section-tag">Issues Found</p>
                <div className="issues-list">
                  {report.issues.length ? (
                    report.issues.map((issue) => (
                      <section className="issue-item" key={`${issue.name}-${issue.severity}`}>
                        <div className="issue-head">
                          <h3>
                            {issue.name} ({issue.severity})
                          </h3>
                          <span
                            className={`mini-pill ${
                              severityTone[issue.severity] || "medium"
                            }`}
                          >
                            {issue.severity}
                          </span>
                        </div>
                        <p>
                          <strong>Explanation:</strong> {issue.explanation}
                        </p>
                        <p>
                          <strong>Impact:</strong> {issue.impact}
                        </p>
                        <p>
                          <strong>Fix:</strong> {issue.fix}
                        </p>
                      </section>
                    ))
                  ) : (
                    <p className="clean-note">
                      No obvious issues were detected by the current heuristic
                      scan.
                    </p>
                  )}
                </div>
              </article>

              <article className="plain-card">
                <p className="section-tag">Plain English Explanation</p>
                <p>{report.plainEnglishExplanation}</p>
                <p className="uncertain-note">
                  Uncertain note: {report.metadata.uncertain}
                </p>
              </article>

              <article className="trust-card">
                <p className="section-tag">Trust Assessment</p>
                <p>{report.trustAssessment}</p>
              </article>
            </>
          )}
        </section>
      </main>
    </div>
  );
}

export default App;
