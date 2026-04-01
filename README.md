# DeepRefine: Multi-Agent Framework for Reducing False Positives of Smart Contract Static Analysis Tools

## 🌟 Overview

Static analysis tools are essential for securing smart contracts but suffer from high false positive (FP) rates. DeepRefine is an automated multi-agent framework designed to filter these false alarms by integrating specialized, tool-augmented LLM agents with deterministic program analysis.

## Key Findings

- **Empirical Study**: We identified that 95.31% of false positives stem from two fundamental flaws: inability to verify preceding execution constraints and failure to evaluate downstream consequences.

- **Performance**: DeepRefine eliminates 72.37% of false alarms while maintaining a 95.35% recall of genuine vulnerabilities.

## 🏗️ Architecture

DeepRefine employs a hybrid architecture with two specialized agents:

- **Precondition Analysis Agent**: Resolves execution constraints and verifies accessibility.

- **Impact Analysis Agent**: Analyzes variable dependencies and traces semantic impacts.

## 🚀 Main Contributions

- **Empirical Insight**: A systematic taxonomy of root causes for FPs in smart contract static analysis.

- **Multi-Agent Framework**: A novel post-refinement paradigm combining LLMs with program analysis.

- **Extensive Evaluation**: Comprehensive benchmarks against traditional analyzers and standalone LLM baselines.

- **Open Source**: Release of the DeepRefine implementation and the curated empirical dataset.

## 📁 Repository Structure

The detailed repository structure and implementation files will be released upon the final publication of the paper.

## 🛠️ Getting Started

Detailed installation and usage instructions will be updated in coordination with the paper's final version.
