using System;
using Microsoft.Data.SqlClient;
using OrderFlow.Data;

namespace OrderFlow.App;

internal static class Program
{
    private static void Main() => Console.WriteLine("OrderFlow consolidated source fixture");

    internal static InvoiceSummary? QueryInvoice(SqlConnection connection)
    {
        return new InvoiceStore().ReadInvoice(connection);
    }

    internal static void QueryOrders(SqlConnection connection)
    {
        var store = new InvoiceStore();
        store.ReadOrder(connection);
        store.ReadOrderStatus(connection);
    }
}
