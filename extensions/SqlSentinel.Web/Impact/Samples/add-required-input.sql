CREATE PROCEDURE sales.ReadOrder
    @OrderId int,
    @CustomerId int
AS
BEGIN
    SELECT @OrderId AS OrderId;
END;
