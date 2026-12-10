# Microsoft Threat Modeling Tool model

| File | What |
|---|---|
| `CyberRange.tm7` | The model. Open it in the Microsoft Threat Modeling Tool (free, Windows) and switch to **View → Analysis View** to see the 174 generated threats with our state and justification for each. |
| `CyberRange-threat-report.htm` | The tool's full report (**Reports → Create Full Report**): diagram, summary and every threat. |
| `threats-reviewed.csv` | The same threat list as a spreadsheet. |
| `tmt-review.md` | Our review: accepted threats mapped to findings, rejected threats with reasons, and the threats the tool missed. |
| `build_model.py`, `stencil-samples.tm7` | How the diagram was laid out: `build_model.py` clones one element of each stencil type from `stencil-samples.tm7` (saved by the tool) into the Level 1 DFD. |
| `review_threats.py` | Writes the review decision and justification onto each generated threat. |

## The model (reproduces the Level 1 DFD in `../threat-model.md`)

- **External interactors:** Anonymous user, Player, Author, Admin.
- **Processes:** Auth / Session, Gameplay, Team management, File service, Content management.
- **Data stores:** SQLite DB, Upload folder.
- **Data flows:** 10 HTTP flows between users and processes, 9 flows between processes and stores.
- **Trust boundaries:** TB1 Internet / Flask application (border), TB4 server data stores (border),
  TB2 role boundary and TB3 team boundary (lines).

## Rebuild

```bash
python docs/ms-tmt/build_model.py docs/ms-tmt/stencil-samples.tm7 docs/ms-tmt/CyberRange.tm7
# open CyberRange.tm7 in the tool, View -> Analysis View, File -> Save As (same name)
python docs/ms-tmt/review_threats.py docs/ms-tmt/CyberRange.tm7
# reopen in the tool, Reports -> Create Full Report
```
