"""Final QA: page count, DOCX/PDF consistency, citations, figure/table references, placeholders.
Usage: python qa.py <docx> <pdf>"""
import re
import sys
import zipfile
import pymupdf
import docx

dx, pdf = sys.argv[1], sys.argv[2]
D = docx.Document(dx)
paras = [p.text for p in D.paragraphs]
cells = [c.text for t in D.tables for r in t.rows for c in r.cells]
dtext = "\n".join(paras + cells)
P = pymupdf.open(pdf)
ptext = "\n".join(p.get_text() for p in P)
norm = lambda s: re.sub(r"\s+", "", s).replace("­", "")

out = []
out.append(f"pages PDF : {len(P)} (limite 25) -> {'OK' if len(P) <= 25 else 'DÉPASSEMENT'}")
imgs = [n for n in zipfile.ZipFile(dx).namelist() if n.startswith("word/media/")]
out.append(f"images dans le DOCX : {len(imgs)}")

# every DOCX paragraph (>= 25 chars) must be found in the PDF text (whitespace-insensitive)
pn = norm(ptext)
missing = [t for t in paras if len(t) >= 25 and norm(t)[:60] not in pn]
out.append(f"paragraphes DOCX absents du PDF : {len(missing)}")
for m in missing[:5]:
    out.append(f"   - {m[:90]}")

# citations
refsec = dtext.split("Références")[-1]
nref = len([p for p in paras if re.match(r"^\[\d+\]\t", p)])
body = dtext.split("\nRéférences\n")[0]
cited = set()
for g in re.findall(r"\[(\d+(?:\]\s*,\s*\[\d+)*)\]", body):
    cited |= {int(x) for x in re.findall(r"\d+", g)}
out.append(f"références listées : {nref} ; citées dans le texte : {len(cited)} ; jamais citées : {sorted(set(range(1, nref + 1)) - cited)} ; citées hors liste : {sorted(c for c in cited if c > nref)}")

# figure / table numbering and references
figs = [int(x) for x in re.findall(r"^Fig\. (\d+)\. ", "\n".join(paras), re.M)]
tabs = [int(x) for x in re.findall(r"^Tableau (\d+)\. ", "\n".join(paras), re.M)]
out.append(f"légendes figures : {figs} ; tableaux : {tabs}")
rf = {int(x) for x in re.findall(r"Fig\. (\d+)", body)}
rt = {int(x) for x in re.findall(r"Tableau (\d+)", body)}
out.append(f"figures non référencées hors légende : {[f for f in figs if len(re.findall(rf'Fig\. {f}\b', body)) < 2]}")
out.append(f"tableaux non référencés hors légende : {[t for t in tabs if len(re.findall(rf'Tableau {t}\b', body)) < 2]}")

# placeholders and artefacts
for pat in ["__", "undefined", "NaN", "null", "{fig:", "{tab:", "{eq:", "TODO"]:
    if pat in dtext:
        out.append(f"!! motif suspect trouvé : {pat!r}")
out.append("auteurs (ordre) : " + ("OK" if "Bchir Youssef, Elarem Firas, Bedoui Azer, Miladi Karim, Riahi Youssef, Ben Slama Hakim, El behi Ahmed, Harzallah Mohamed Amine" in dtext else "ÉCART"))
print("\n".join(out))
