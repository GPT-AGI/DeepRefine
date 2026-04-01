# DeepRefine: Multi-Agent Framework for Reducing False Positives of Smart Contract Static Analysis Tools

## 🌟 Overview

Static analysis tools are essential for securing smart contracts but suffer from high false positive (FP) rates. DeepRefine is an automated multi-agent framework designed to filter these false alarms by integrating specialized, tool-augmented LLM agents with deterministic program analysis.

## 📊 Performance at a Glance

Compared to standalone SAST tools and LLM baselines, DeepRefine achieves:
- **High Precision**: Eliminates **72.37%** of false alarms.
- **Robust Recall**: Maintains **95.35%** recall of genuine vulnerabilities.
- **Explainability**: Provides detailed reasoning for every TP/FP verdict.

## 🏗️ Repository Structure

```text
DeepRefine/
├── agents/             # Multi-agent implementation
│   ├── main_agent.py   # Task dispatching and aggregation
│   ├── sub_agent.py    # Specialized agents (Precondition/Impact)
│   ├── llm_client.py   # Robust LLM API client with retries
│   └── definitions.py  # Function tools definitions for agents
├── core/               # Deterministic program analysis engine
│   ├── audit_workflow.py # Core pipeline logic
│   ├── code_parser.py  # AST and context extraction
│   ├── executor.py     # Tool execution environment
│   └── solc_manager.py # Dynamic Solidity compiler manager
├── data/
│   └── empirical/      # Empirical study datasets and FP taxonomy
├── prompts/            # Semantic-based prompt templates
│   ├── decision.txt    # Final Lead Auditor prompt
│   ├── reentrancy_*.txt # Reentrancy specific guidance/examples
│   └── ...             # Other vulnerability-specific prompts
├── scripts/            # Evaluation and utility scripts
│   ├── batch_agent_runner.py # Large-scale evaluation (DeepRefine)
│   ├── baseline_runner.py    # Baseline evaluation (Direct LLM)
│   └── cost_analyzer.py      # Token usage and cost analysis
├── tools/              # SAST tool wrappers and pre-processors
├── main.py             # Entry point for single contract analysis
└── requirements.txt    # Project dependencies
```

## 🚀 Quick Start

### 1. Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/your-repo/DeepRefine.git
cd DeepRefine
pip install -r requirements.txt
```

Ensure you have `solc-select` installed for managing Solidity compiler versions:

```bash
pip install solc-select
solc-select install 0.4.24  # and other versions as needed
```

### 2. Configuration

Set your OpenRouter API key as an environment variable:

```bash
export OPENROUTER_API_KEY='your_api_key_here'
```

### 3. Usage

#### Analyze a Single Contract
To run DeepRefine on a single preprocessed JSON finding:

```bash
python main.py --json data/sample_finding.json --case-id test_run
```

#### Run Batch Evaluation
To evaluate a whole tool's output (e.g., Slither):

```bash
python scripts/batch_agent_runner.py --tool slither --run-llm --limit 10
```

#### Cost Analysis
To calculate the token costs for the framework:

```bash
python scripts/cost_analyzer.py --tool slither --samples 5
```


## 🛠️ Requirements
- Python 3.9+
- OpenAI / OpenRouter API Key
- [solc-select](https://github.com/crytic/solc-select)
- [Slither](https://github.com/crytic/slither) (if running tool-augmented tasks)

## ⚠️ Disclaimer
This tool is provided for **research and academic purposes only**. It should NOT be used as the sole source of security validation for production smart contracts. The authors and their institutions are not responsible for any security incidents or financial losses resulting from its use.

