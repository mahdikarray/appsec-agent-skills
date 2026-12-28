export async function loadInvoice(db, tenantId, id) {
  return db.query('SELECT * FROM invoices WHERE tenant_id = $1 AND id = $2', [
    tenantId,
    id,
  ]);
}
