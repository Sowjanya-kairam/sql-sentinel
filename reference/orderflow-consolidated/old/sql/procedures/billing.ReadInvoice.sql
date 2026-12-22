CREATE PROCEDURE billing.ReadInvoice
    @InvoiceId int
AS
BEGIN
    SELECT @InvoiceId AS InvoiceId, 100 AS CustomerId;
END;
