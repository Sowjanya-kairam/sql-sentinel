CREATE PROCEDURE billing.ReadInvoice
    @InvoiceId int,
    @CustomerId int = NULL
AS
BEGIN
    SELECT @InvoiceId AS InvoiceId, 100 AS CustomerId;
END;
