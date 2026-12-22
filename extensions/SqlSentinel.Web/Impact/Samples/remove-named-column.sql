CREATE PROCEDURE billing.ReadInvoice
    @InvoiceId int
AS
BEGIN
    SELECT @InvoiceId AS InvoiceId;
END;
