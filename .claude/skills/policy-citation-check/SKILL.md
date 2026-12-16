---
name: policy-citation-check
description: Verify that a draft prior-auth determination cites exact payer policy sections ([DocId#PageN]) that exist in the retrieved policy context, and reject drafts with missing or invented citations or codes.
---

# Policy citation check

Run this on every draft determination memo before it goes to a clinician.

## Steps
1. Collect the allowed citations: the `retrieved_citations` from PolicyRAGAgent, or list them with
   `python -c "from app.rag.store import chunks_for_doc; print([c.citation for c in chunks_for_doc('<DOC_ID>', 'dr.rao')])"`.
2. Run the groundedness check:
   `python -c "import json,sys; from app.guardrails.output_rails import groundedness, validate_schema; m=json.load(open(sys.argv[1])); print(validate_schema(m)); print(groundedness(m, set(sys.argv[2].split(',')), open(sys.argv[3]).read()))" memo.json "<cit1,cit2>" context.txt`
3. **Reject** the draft (return `{"accepted": false, "reasons": [...]}`) when ANY of these hold:
   - a `criteria_assessment` item has no `citation`, or the citation is not in the allowed set
   - `hallucinated_codes` is non-empty (an ICD-10/CPT code not in the claim or policy)
   - groundedness `score` < 0.95
   - recommendation is `DENY` and `requires_clinician_hitl` is not `true`
4. Otherwise return `{"accepted": true}`.

## Citation format
`[POL-A-KNEE-MRI-73721#Page1]` — DocId exactly as in the policy front-matter, `#Page` + page number.
