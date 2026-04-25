import { useState } from "react";
import axios from "axios";

export default function App() {
  const [code, setCode] = useState("");
  const [result, setResult] = useState(null);

  const analyze = async () => {
    try {
      const res = await axios.post("http://localhost:5000/analyze", {
        code
      });
      setResult(res.data);
    } catch (err) {
      alert("Error analyzing contract");
    }
  };

  return (
    <div style={{ padding: "20px", fontFamily: "Arial" }}>
      <h1>Smart Contract Risk Analyzer</h1>

      <textarea
        rows="15"
        cols="80"
        placeholder="Paste Solidity contract here..."
        value={code}
        onChange={(e) => setCode(e.target.value)}
      />

      <br /><br />

      <button onClick={analyze}>Analyze</button>

      {result && (
        <div style={{ marginTop: "20px" }}>
          <h2>Risk Score: {result.riskScore}</h2>

          {result.issues.map((issue, index) => (
            <div key={index} style={{ marginBottom: "10px" }}>
              <strong>{issue.type}</strong>
              <p>{issue.explanation}</p>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}