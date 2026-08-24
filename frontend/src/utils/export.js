import jsPDF from 'jspdf'
import 'jspdf-autotable'

// ── CSV Export ─────────────────────────────────────────────────────────────────

export function exportCSV(data, filename = 'report.csv') {
  if (!data?.length) return
  const headers = Object.keys(data[0])
  const rows = data.map(row =>
    headers.map(h => {
      const val = row[h] ?? ''
      const s = typeof val === 'object' ? JSON.stringify(val) : String(val)
      return `"${s.replace(/"/g, '""')}"`
    }).join(',')
  )
  const csv = [headers.join(','), ...rows].join('\n')
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' })
  const url  = URL.createObjectURL(blob)
  const a    = document.createElement('a')
  a.href = url; a.download = filename; a.click()
  URL.revokeObjectURL(url)
}

// ── PDF Export ─────────────────────────────────────────────────────────────────

export function exportPDF({ title, subtitle, columns, rows, filename = 'report.pdf', summary = [] }) {
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' })
  const pageW = doc.internal.pageSize.getWidth()

  // Header bar
  doc.setFillColor(15, 23, 42)
  doc.rect(0, 0, pageW, 22, 'F')
  doc.setTextColor(99, 102, 241)
  doc.setFontSize(16); doc.setFont('helvetica', 'bold')
  doc.text('🛡 ThreatSense v2.0', 12, 14)
  doc.setTextColor(148, 163, 184)
  doc.setFontSize(10); doc.setFont('helvetica', 'normal')
  doc.text(`Generated: ${new Date().toLocaleString()}`, pageW - 12, 14, { align: 'right' })

  // Title
  doc.setTextColor(241, 245, 249)
  doc.setFontSize(14); doc.setFont('helvetica', 'bold')
  doc.text(title, 12, 32)
  if (subtitle) {
    doc.setFontSize(10); doc.setFont('helvetica', 'normal')
    doc.setTextColor(148, 163, 184)
    doc.text(subtitle, 12, 39)
  }

  // Summary pills
  let startY = subtitle ? 47 : 42
  if (summary.length) {
    summary.forEach((s, i) => {
      const x = 12 + i * 65
      doc.setFillColor(30, 41, 59)
      doc.roundedRect(x, startY, 60, 14, 2, 2, 'F')
      doc.setTextColor(148, 163, 184); doc.setFontSize(8)
      doc.text(s.label, x + 4, startY + 5)
      doc.setTextColor(241, 245, 249); doc.setFontSize(11); doc.setFont('helvetica', 'bold')
      doc.text(String(s.value), x + 4, startY + 12)
      doc.setFont('helvetica', 'normal')
    })
    startY += 20
  }

  // Table
  doc.autoTable({
    startY,
    head: [columns.map(c => c.header)],
    body: rows.map(r => columns.map(c => {
      const v = r[c.key] ?? '—'
      return typeof v === 'object' ? JSON.stringify(v) : String(v)
    })),
    styles: { fontSize: 8, cellPadding: 3, textColor: [203, 213, 225], fillColor: [15, 23, 42] },
    headStyles: { fillColor: [30, 41, 59], textColor: [148, 163, 184], fontStyle: 'bold', fontSize: 8 },
    alternateRowStyles: { fillColor: [30, 41, 59] },
    tableLineColor: [51, 65, 85], tableLineWidth: 0.2,
    margin: { left: 12, right: 12 },
  })

  // Footer
  const pages = doc.internal.getNumberOfPages()
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i)
    doc.setFillColor(15, 23, 42)
    doc.rect(0, doc.internal.pageSize.getHeight() - 10, pageW, 10, 'F')
    doc.setTextColor(71, 85, 105); doc.setFontSize(7)
    doc.text(`ThreatSense v2.0 — Confidential — Page ${i} of ${pages}`, pageW / 2, doc.internal.pageSize.getHeight() - 3, { align: 'center' })
  }

  doc.save(filename)
}

// ── Date helpers ───────────────────────────────────────────────────────────────

export function fmtDate(d) {
  if (!d) return '—'
  return new Date(d).toLocaleString('en-IN', { day:'2-digit', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' })
}

export function fmtScore(n) { return n != null ? (n * 100).toFixed(1) + '%' : '—' }
