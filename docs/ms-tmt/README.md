# Microsoft Threat Modeling Tool model

The `.tm7` model is built in the **Microsoft Threat Modeling Tool** (Windows GUI,
free from Microsoft). This folder holds the review notes; add the saved
`CyberRange.tm7` file here when you build it.

## How to build the model (reproduces our Level 1 DFD)

1. Install the Microsoft Threat Modeling Tool and create a new model.
2. Add **External Interactors**: `Anonymous user`, `Player`, `Author`, `Admin`.
3. Add **Processes**: `Auth/Session`, `Gameplay`, `Team mgmt`, `Content mgmt`,
   `File service`.
4. Add **Data Stores**: `SQLite DB`, `Upload folder`.
5. Draw **Data Flows** matching `docs/threat-model.md` §4 (HTTP requests in,
   SQL and file access to the stores).
6. Draw **Trust Boundary** lines: TB1 (Internet border), TB4 (data-store border),
   and dotted boundaries for TB2 (role) and TB3 (team).
7. Switch to **Analysis View** to read the auto-generated STRIDE threats, then
   fill in the review in `tmt-review.md`.
8. Save as `CyberRange.tm7` in this folder and export the report (optional).
