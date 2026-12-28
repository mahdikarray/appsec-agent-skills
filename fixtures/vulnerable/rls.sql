ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY invoices_open_read ON invoices
  FOR SELECT
  USING (true);

CREATE OR REPLACE FUNCTION get_tenant_total(p_id uuid)
RETURNS numeric
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  RETURN (SELECT sum(amount) FROM invoices WHERE tenant_id = p_id);
END;
$$;
