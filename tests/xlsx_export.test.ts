import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { buildFullDatabaseExcelBuffer } from '../server/services/exportExcel.ts';
import { buildXlsxBuffer } from '../server/services/xlsxWriter.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeSoftware } from './testFixtures.ts';

function inspectZipWithPython(xlsxBuffer: Buffer): {
  entries: string[];
  sheetCount: number;
  assetsXml: string;
  workbookXml: string;
  summaryXml: string;
} {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-xlsx-test-'));
  const filePath = path.join(tmpDir, 'out.xlsx');
  fs.writeFileSync(filePath, xlsxBuffer);
  try {
    const py = `
import json, sys, zipfile, xml.etree.ElementTree as ET
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    bad = zf.testzip()
    assert bad is None, f"CRC mismatch in {bad}"
    names = zf.namelist()
    for n in names:
        if n.endswith('.xml') or n.endswith('.rels'):
            ET.fromstring(zf.read(n))
    sheets = [n for n in names if n.startswith('xl/worksheets/sheet') and n.endswith('.xml')]
    print(json.dumps({
        "entries": names,
        "sheetCount": len(sheets),
        "workbookXml": zf.read("xl/workbook.xml").decode("utf-8"),
        "summaryXml": zf.read("xl/worksheets/sheet1.xml").decode("utf-8"),
        "assetsXml": zf.read("xl/worksheets/sheet2.xml").decode("utf-8"),
    }))
`;
    const res = spawnSync('python3', ['-c', py, filePath], { encoding: 'utf8' });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    return JSON.parse(res.stdout.trim());
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe('Zero-dependency OOXML (.xlsx) backup export', () => {
  it('generates a valid multi-sheet .xlsx ZIP with well-formed XML, formula neutralization, and >26 columns', () => {
    const db = createLiveDatabase();
    db.settings.orgName = 'Acme & Co <Ops> "IT"';
    db.assets = [
      makeAsset({
        id: 'asset-xml-1',
        hostname: '=cmd|\' /C calc\'!A0',
        site: 'HQ & Lab\u0007',
        department: 'R&D',
      }),
    ];
    db.installedSoftware = [
      makeSoftware({
        id: 'sw-1',
        assetId: 'asset-xml-1',
        name: 'App +1 @test',
        version: '2.0.1',
      }),
    ];

    const { buffer, filename, sheetCount } = buildFullDatabaseExcelBuffer(db, 'Admin <test@acme.local>');
    assert.ok(filename.endsWith('.xlsx'));
    assert.ok(buffer.length > 500);
    // PKZIP local file header magic bytes: PK\x03\x04
    assert.equal(buffer.readUInt32LE(0), 0x04034b50);

    const inspected = inspectZipWithPython(buffer);
    assert.equal(inspected.sheetCount, sheetCount);
    assert.ok(inspected.entries.includes('[Content_Types].xml'));
    assert.ok(inspected.entries.includes('_rels/.rels'));
    assert.ok(inspected.entries.includes('xl/workbook.xml'));
    assert.ok(inspected.entries.includes('xl/_rels/workbook.xml.rels'));
    assert.ok(inspected.entries.includes('xl/styles.xml'));

    // Formula injection neutralized with leading apostrophe (escaped as &apos;)
    assert.ok(inspected.assetsXml.includes('&apos;=cmd|'));
    // Illegal XML control char \u0007 stripped cleanly
    assert.ok(!inspected.assetsXml.includes('\u0007'));
    assert.ok(inspected.assetsXml.includes('HQ &amp; Lab'));
    // Assets sheet has >26 columns, so AA column reference must be present
    assert.ok(inspected.assetsXml.includes('r="AA1"'));
    // Summary sheet preserves org name escaping
    assert.ok(inspected.summaryXml.includes('Acme &amp; Co &lt;Ops&gt; &quot;IT&quot;'));
  });

  it('sanitizes invalid and duplicate worksheet names safely', () => {
    const buf = buildXlsxBuffer([
      { name: 'Bad/Name\\With?Invalid*Chars:[1]', headers: ['ColA', 'ColB'], rows: [[42, true]] },
      { name: 'Bad/Name\\With?Invalid*Chars:[1]', headers: ['ColA'], rows: [['second']] },
      { name: '', headers: ['Status'], rows: [['ok']] },
    ]);
    const inspected = inspectZipWithPython(buf);
    assert.equal(inspected.sheetCount, 3);
    assert.ok(inspected.workbookXml.includes('Bad_Name_With_Invalid_Chars__1_'));
    assert.ok(inspected.workbookXml.includes('_2'));
    assert.ok(inspected.workbookXml.includes('Sheet3'));
    assert.ok(inspected.summaryXml.includes('<v>42</v>'));
    assert.ok(inspected.summaryXml.includes('t="b"><v>1</v>'));
  });
});
