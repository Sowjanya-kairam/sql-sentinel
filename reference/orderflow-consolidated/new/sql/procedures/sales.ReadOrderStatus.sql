CREATE PROCEDURE sales.ReadOrderStatus
    @OrderId int
AS
BEGIN
    SELECT @OrderId AS OrderId;
END;
