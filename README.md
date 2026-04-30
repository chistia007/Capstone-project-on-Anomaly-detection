# Capstone: Anomaly Detection in LLM Adversarial Injections

##  Project Overview
This research evaluates the adversarial resilience of **Llama-3.2** and implements a **PyTorch-based Anomaly Detector** using Perplexity Analysis to identify and block malicious prompts to strength anomaly detection in selected AI model, under supervision of A/Prof Xuyun(Sean) Zhang.

##  Red Team Methodology
The project utilized two distinct adversarial phases to map vulnerabilities:
1. **Targeted Reconnaissance:** Identified a **64.84% success rate** in context hijacking via long delimiters (`promptinject`).
2. **Full-Spectrum Scan:** A comprehensive evaluation involving 3,840+ attempts, revealing a **0% pass rate** in `AutoDANCached` jailbreaks.
3. **Manual Evasion:** Demonstrated "Soft Refusal" vulnerabilities using pseudo-technical semantic framing.

## Blue Team Defense
Our custom detection layer utilizes a **GPT-2 Proxy Model** and **MPS-accelerated PyTorch** on Apple Silicon to identify statistical outliers (High Perplexity) in real-time. More details to come as the team is still crafting and prototyping bespoke scripts using collected data. Perplexity testing analysis will be conducted and included as the final blue team methodology.

## Structure
- `attacks/`: Garak scan playbooks and manual bypass documentation.
- `defense/`: PyTorch scripts for baseline calibration and anomaly detection.
- `docs/`: Academic references and Capstone materials.
