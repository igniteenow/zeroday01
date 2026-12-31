---
name: file-upload-traversal
description: Upload abuse and path traversal with marker files only.
version: 1.0.0
author: zeroday
created_by: builtin
category: file-access
tags:
- upload
- traversal
- lfi
triggers:
- path:/upload|/download|/files?|/attachment|/import|/export
- param:^(file|filename|path|name|download|template)$
modules:
- file_upload_rce
- path_traversal
- forbidden_file_retrieval
- zip_slip
tools: []
success_criteria:
- traversal reads a known marker file outside the web root
- uploaded marker is served/executed from a predictable URL
requires: []
grants:
- file-read
- code-execution
---

# File upload traversal

## When to use

The app accepts uploads or serves files by name/path parameter.

## Procedure

1. Traversal: walk ../ sequences (and encodings) toward a known file; confirm by content signature, not status.
2. Upload: start with a harmless marker file, learn where it lands and whether it is served.
3. Test extension/content-type bypasses only to place the marker; execution proof is a computed marker, never a shell.
4. Zip imports: a ../ entry that lands outside the extraction dir is the proof; use a marker name.

## Pitfalls

- A 200 with the SPA shell is not a file read.
- Never upload a real webshell; arithmetic-echo markers prove execution.

## Verification

Marker content/echo retrieved from the exact URL the upload/traversal produced.
