export async function loadInvoice(db, tenantId, id) {
  return db.query(`SELECT * FROM invoices WHERE tenant_id = '${tenantId}' AND id = '${id}'`);
}
