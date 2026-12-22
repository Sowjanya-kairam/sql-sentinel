CREATE PROCEDURE sales.ReadOrderStatus
    @OrderId int,
    @IncludeCancelled bit
AS
BEGIN
    SELECT @OrderId AS OrderId;
END;
