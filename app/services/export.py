# app/services/export.py

import json
import csv
import io


def scan_to_json(scan):
    return json.dumps(scan, indent=2, default=str)


def scan_to_csv(scan):
    output = io.StringIO()
    writer = csv.writer(output)

    for key, value in scan.items():
        writer.writerow([key, value])

    return output.getvalue()