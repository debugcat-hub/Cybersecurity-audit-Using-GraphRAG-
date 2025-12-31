# Cybersecurity Audit Using GraphRAG

This project generates a cybersecurity audit report using an offline GraphRAG-based approach.  
The system processes structured audit inputs, builds a knowledge graph, and produces a formal security audit report in Markdown format.

The entire system runs **offline**.

---

## Requirements

- Python 3.9 or higher
- LM Studio (mandatory – for offline embeddings)
- Pandoc (optional, for PDF conversion)

---

## Dependencies

Install required Python dependencies:

```bash
pip install pypandoc networkx pandas


To run this file first install the dependencies and full system is offline so install lm-studio for it and then run the files in this order 
run python main.py sample_audit_input.zip
python lm_studio_embedding.py
python knowledge_graph.py
python report_generator.py
there is a sample zip file present here for just show it depends upon you how to use that file 
the generated report would be in .md extension au ca convert it to pdf using py2pandoc lib 
