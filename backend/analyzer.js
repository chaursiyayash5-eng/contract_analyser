const SEVERITY_ORDER = {
  Low: 1,
  Medium: 2,
  High: 3,
  Critical: 4,
};

const RISK_LABELS = ["Low", "Medium", "High", "Critical"];

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function countMatches(source, regex) {
  return (source.match(regex) || []).length;
}

function extractContractName(source) {
  const match = source.match(/\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)/);
  return match ? match[1] : "Unknown Contract";
}

function buildIssue(name, severity, explanation, impact, fix, evidence = []) {
  return {
    name,
    severity,
    explanation,
    impact,
    fix,
    evidence: unique(evidence),
  };
}

function detectIssues(source) {
  const issues = [];
  const lowerSource = source.toLowerCase();

  const hasOwner =
    /\bowner\b/.test(source) ||
    /\bonlyOwner\b/.test(source) ||
    /\bOwnable\b/.test(source);

  const hasLowLevelCall =
    /\.call\s*\{/.test(source) ||
    /\.call\s*\(/.test(source) ||
    /\.delegatecall\s*\(/.test(source) ||
    /\.staticcall\s*\(/.test(source);

  const externalTransferPatterns = [
    /\.call\s*\{/,
    /\.transfer\s*\(/,
    /\.send\s*\(/,
  ];

  if (
    externalTransferPatterns.some((pattern) => pattern.test(source)) &&
    !/\bnonReentrant\b/.test(source)
  ) {
    issues.push(
      buildIssue(
        "Possible Reentrancy Risk",
        "High",
        "The contract sends funds or makes an external call without any obvious reentrancy guard in the code.",
        "A malicious contract may call back into the function before the first execution finishes, which can let it drain funds or break accounting.",
        "Use the checks-effects-interactions pattern and add a reentrancy guard such as `nonReentrant` around sensitive flows.",
        [".call", ".transfer", ".send"]
      )
    );
  }

  if (/\btx\.origin\b/.test(source)) {
    issues.push(
      buildIssue(
        "Uses tx.origin For Authorization",
        "High",
        "The contract appears to rely on `tx.origin`, which is an unsafe way to identify the real caller.",
        "Attackers can trick users into calling another contract first, then bypass authorization checks unexpectedly.",
        "Replace `tx.origin` checks with `msg.sender`-based access control."
      )
    );
  }

  if (/\bselfdestruct\b|\bsuicide\b/.test(lowerSource)) {
    issues.push(
      buildIssue(
        "Self-Destruct Capability",
        "Critical",
        "The code contains a self-destruct style instruction.",
        "If reachable, the contract can be disabled and any remaining funds can potentially be redirected.",
        "Remove self-destruct logic unless it is absolutely necessary and strongly protected."
      )
    );
  }

  if (/\.delegatecall\s*\(/.test(source)) {
    issues.push(
      buildIssue(
        "Delegatecall / Upgradeability Risk",
        "High",
        "The contract uses `delegatecall`, which means outside code may run in this contract's storage context.",
        "A bad implementation contract or admin mistake can rewrite balances, ownership, or core logic after deployment.",
        "Restrict upgrades, publish admin powers clearly, and audit the full proxy-plus-implementation flow."
      )
    );
  }

  if (/\bupgradeTo\b|\bsetImplementation\b|\bimplementation\b/.test(source)) {
    issues.push(
      buildIssue(
        "Logic Can Change After Deployment",
        "High",
        "The contract includes upgrade-related logic or implementation pointers.",
        "Users may believe the rules are fixed, but an admin could swap the logic later and change how funds or tokens behave.",
        "Document upgrade powers clearly, use a timelock or multisig, and publish upgrade events."
      )
    );
  }

  if (
    hasOwner &&
    /\b(withdraw|drain|sweep|rescue|claimStuck|emergencyWithdraw)\b/i.test(source)
  ) {
    issues.push(
      buildIssue(
        "Privileged Fund Withdrawal",
        "Critical",
        "Owner-like permissions appear to control a function that can withdraw or sweep assets.",
        "An admin may be able to move contract funds at will, which can become a rug-pull or centralization risk.",
        "Limit rescue logic, document it clearly, and use multisig plus timelocks for any emergency function."
      )
    );
  }

  if (hasOwner && /\b(mint|_mint)\b/.test(source)) {
    issues.push(
      buildIssue(
        "Minting Rights Present",
        "High",
        "The code includes minting logic and also appears to have an owner or admin role.",
        "Token supply may increase after launch, which can dilute holders and crash the token value.",
        "Cap the supply or permanently renounce minting rights if fixed supply is expected."
      )
    );
  }

  if (/\bblacklist\b|\bisBlacklisted\b|\bsetBlacklist\b/i.test(source)) {
    issues.push(
      buildIssue(
        "Blacklist / Transfer Blocking",
        "High",
        "The contract appears to support blacklisting or selectively blocking addresses.",
        "Users may buy the token but later become unable to transfer or sell it.",
        "Disclose blacklist powers clearly, or remove them if the token is meant to be permissionless."
      )
    );
  }

  if (/\b(pause|unpause|whenNotPaused|setTradingEnabled|tradingOpen)\b/.test(source)) {
    issues.push(
      buildIssue(
        "Trading Control Switch",
        "Medium",
        "The code includes pause or trading toggle logic.",
        "An admin may be able to freeze transfers or control when normal users can trade.",
        "Explain the trading controls publicly and restrict them to emergency-only use."
      )
    );
  }

  if (
    /\b(fee|tax|liquidityFee|marketingFee|sellFee|buyFee)\b/i.test(source) &&
    /\b(set|update|change).{0,20}(fee|tax)\b/i.test(source)
  ) {
    issues.push(
      buildIssue(
        "Adjustable Fees",
        "High",
        "The contract appears to let someone change token fees or taxes after deployment.",
        "High or sudden fee changes can trap holders, block selling, or extract value from every transfer.",
        "Hard-cap fees in code and emit clear events when fee parameters change."
      )
    );
  }

  if (/\bfor\s*\(|\bwhile\s*\(/.test(source) && /\.transfer\s*\(|\.call\s*\{/.test(source)) {
    issues.push(
      buildIssue(
        "Loop With External Calls",
        "Medium",
        "The contract loops while sending funds or calling outside addresses.",
        "Large recipient lists can make transactions run out of gas, causing denial-of-service or stuck payouts.",
        "Use pull-based withdrawals or chunk large operations across multiple transactions."
      )
    );
  }

  if (/block\.timestamp/.test(source) && /\b(random|lottery|winner|raffle)\b/i.test(source)) {
    issues.push(
      buildIssue(
        "Weak Randomness Source",
        "Medium",
        "The contract appears to use block timestamps for randomness-sensitive behavior.",
        "Miners or validators may influence timestamps enough to bias games, raffles, or winner selection.",
        "Use a secure randomness oracle or commit-reveal scheme."
      )
    );
  }

  if (hasLowLevelCall) {
    issues.push(
      buildIssue(
        "Unsafe External Call Surface",
        "Medium",
        "The contract uses low-level external calls.",
        "Low-level calls are easy to misuse and can silently fail or open up unexpected execution paths.",
        "Check return values carefully and isolate external calls from critical state changes."
      )
    );
  }

  if (
    /pragma solidity\s+\^?0\.(4|5|6|7)\./.test(source) &&
    !/SafeMath/.test(source) &&
    /\b(\+\+|--|\+=|-=|\*=|\/=)\b/.test(source)
  ) {
    issues.push(
      buildIssue(
        "Legacy Arithmetic Safety Risk",
        "Medium",
        "The contract targets an older Solidity range where arithmetic overflow checks may not exist by default.",
        "Math bugs can corrupt balances, supplies, or accounting in subtle ways.",
        "Upgrade to Solidity 0.8+ or use checked math libraries consistently."
      )
    );
  }

  return issues;
}

function summarizeContract(source, issues) {
  const contractName = extractContractName(source);
  const hasTokenSignals =
    /\bERC20\b|\btransfer\b|\bbalanceOf\b|\bapprove\b|\ballowance\b/.test(source);
  const hasPayableFlows = /\bpayable\b|\bmsg\.value\b/.test(source);
  const hasAdminControls =
    /\bonlyOwner\b|\bOwnable\b|\badmin\b|\bowner\b/.test(source);

  const parts = [`${contractName} is a smart contract`];

  if (hasTokenSignals) {
    parts.push("that behaves like a token or token-related contract");
  } else if (hasPayableFlows) {
    parts.push("that receives or moves blockchain funds");
  } else {
    parts.push("with custom on-chain business logic");
  }

  if (hasAdminControls) {
    parts.push("and it includes admin-style control over important actions");
  }

  if (!issues.length) {
    parts.push(
      "I did not find any obvious red-flag patterns from this text-only scan, but that is not the same as a full formal audit."
    );
  } else {
    parts.push(
      `and this scan found ${issues.length} potential risk${issues.length === 1 ? "" : "s"} that should be reviewed before real funds are involved`
    );
  }

  return `${parts.join(" ")}.`;
}

function getRiskLevel(issues) {
  if (!issues.length) {
    return "Low";
  }

  const highest = issues.reduce((max, issue) => {
    return Math.max(max, SEVERITY_ORDER[issue.severity] || 1);
  }, 1);

  if (highest >= 4) {
    return "Critical";
  }

  const highCount = issues.filter((issue) => issue.severity === "High").length;
  if (highest === 3 && highCount >= 2) {
    return "Critical";
  }

  return RISK_LABELS[highest - 1];
}

function buildTrustAssessment(riskLevel, issues) {
  if (riskLevel === "Critical") {
    return "Not safe for normal users. The contract shows strong rug-pull, fund-drain, or rule-changing risk and should be avoided unless a trusted auditor fully clears it.";
  }

  if (riskLevel === "High") {
    return "Not safe for normal users right now. There are serious trust or security concerns that could affect funds, transfers, or contract rules.";
  }

  if (riskLevel === "Medium") {
    return "Use caution. This contract may be usable, but it has meaningful risks or centralization controls that users should understand before interacting.";
  }

  if (!issues.length) {
    return "No obvious red flags were found by this heuristic scan, but that is still not a guarantee of safety. A manual audit is still the safer path.";
  }

  return "Relatively safer than the average risky contract in this scan, but still not guaranteed safe.";
}

function analyzeContract(sourceCode = "") {
  const source = String(sourceCode || "").trim();

  if (!source) {
    throw new Error("Contract source code is required.");
  }

  const issues = detectIssues(source).sort((a, b) => {
    return (SEVERITY_ORDER[b.severity] || 1) - (SEVERITY_ORDER[a.severity] || 1);
  });

  const riskLevel = getRiskLevel(issues);
  const contractName = extractContractName(source);

  const mainConcerns = unique(issues.slice(0, 4).map((issue) => issue.name));

  return {
    summary: {
      contractName,
      riskLevel,
      mainConcerns,
      issueCount: issues.length,
    },
    issues,
    plainEnglishExplanation: summarizeContract(source, issues),
    trustAssessment: buildTrustAssessment(riskLevel, issues),
    metadata: {
      lineCount: source.split(/\r?\n/).length,
      functionCount: countMatches(source, /\bfunction\b/g),
      contractCount: countMatches(source, /\bcontract\b/g),
      scannedAt: new Date().toISOString(),
      uncertain:
        "This is a heuristic scan based on source patterns. Complex logic, inherited contracts, and hidden external dependencies may need manual review.",
    },
  };
}

module.exports = {
  analyzeContract,
};
