"""Repo-specific use cases in Hinglish, deterministic.

Each use case is inferred from a keyword found in the repo's own text (README headings, features,
topics, description, SKILL.md). The output names the keyword, so an inferred use case is never
presented as something the README states.
"""
import re

RULES = [
    (r"\bpdf\b", "PDF files se text ya tables nikalna, ya PDF ko Excel/Word mein badalna."),
    (r"\bxlsx|excel|spreadsheet|\bcsv\b", "Spreadsheet ya CSV data ko process, clean ya analyze karna."),
    (r"\bocr\b|scanned", "Scanned documents ya images se text nikalna (OCR)."),
    (r"caption|subtitle|transcri", "Video ya audio ke captions ya transcript banana."),
    (r"\bvideo\b|\bffmpeg\b", "Videos edit, convert ya clip karna."),
    (r"text[- ]to[- ]speech|\btts\b|\bvoice\b|speech", "Text ko awaaz (voice) mein badalna ya audio process karna."),
    (r"\bmcp\b", "Claude ya dusre AI tools ko naye external tools/data se connect karna."),
    (r"skill", "Claude ke liye reusable skill banana ya kisi skill ko apne kaam mein use karna."),
    (r"\bn8n\b", "n8n mein ready-made automation workflow reuse karna."),
    (r"github action|\bci\b|\bcd\b", "GitHub repo par automatic checks ya workflows chalana."),
    (r"docker", "Isko Docker container mein chalana (setup aasaan ho sakta hai)."),
    (r"scrap|crawl", "Websites se data collect karna."),
    (r"\bimage|photo|\bpng\b|\bjpe?g\b|stable diffusion", "Images process, edit ya generate karna."),
    (r"\b3d\b|blender|render|animation", "3D models ya animation par kaam karna."),
    (r"\bnotes?\b|knowledge|markdown|obsidian", "Notes aur knowledge base organize karna."),
    (r"chatbot|\bllm\b|\brag\b|agent", "Apna chatbot, agent ya RAG system banana."),
    (r"\bcli\b", "Terminal (command line) se kaam tez karne ke liye use karna."),
    (r"\bapi\b", "Apne app ya script mein API ke through data ya service use karna."),
]


def repo_use_cases(text_blob, max_items=4):
    """Return up to max_items {"text", "basis"} entries. text_blob is lowercase-safe."""
    blob = (text_blob or "").lower()
    out = []
    for pattern, sentence in RULES:
        m = re.search(pattern, blob)
        if m:
            out.append({"text": sentence, "basis": f"keyword '{m.group(0)}' found in repo text"})
        if len(out) >= max_items:
            break
    return out


def default_for_category(category):
    fallback = {
        "AI Agents and Autonomous Agents": "Multi-step kaam agent ke through automate karna.",
        "Claude Skills and Agent Skills": "Claude ke liye custom skills banana aur use karna.",
        "MCP Servers and MCP Tools": "Claude ko external tools se connect karna.",
        "Coding and Programming Tools": "Code likhne aur debug karne mein help lena.",
        "Productivity and Utility Tools": "Roz ke chhote kaam tez karne ke liye utility ki tarah use karna.",
    }
    return fallback.get(category, "Is project ko chhote test project par pehle try karke dekhna.")
