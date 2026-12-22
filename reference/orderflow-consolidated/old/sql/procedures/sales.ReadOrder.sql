CREATE PROCEDURE sales.ReadOrder
    @OrderId int
AS
BEGIN
    SELECT @OrderId AS OrderId;
END;
