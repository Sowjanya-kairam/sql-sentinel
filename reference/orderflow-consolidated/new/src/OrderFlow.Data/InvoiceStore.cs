using System.Data;
using Microsoft.Data.SqlClient;

namespace OrderFlow.Data;

public sealed class InvoiceStore
{
    public InvoiceSummary? ReadInvoice(SqlConnection connection)
    {
        using var command = new SqlCommand("billing.ReadInvoice", connection);
        command.CommandType = CommandType.StoredProcedure;
        command.Parameters.AddWithValue("@InvoiceId", 42);

        using SqlDataReader reader = command.ExecuteReader();
        int invoiceIdOrdinal = reader.GetOrdinal("InvoiceId");
        return reader.Read()
            ? new InvoiceSummary(reader.GetInt32(invoiceIdOrdinal))
            : null;
    }

    public void ReadOrder(SqlConnection connection)
    {
        using var command = new SqlCommand("sales.ReadOrder", connection);
        command.CommandType = CommandType.StoredProcedure;
        command.Parameters.AddWithValue("@OrderId", 7);
        command.Parameters.AddWithValue("@CustomerId", 4);
        command.ExecuteNonQuery();
    }

    public void ReadOrderStatus(SqlConnection connection)
    {
        using var command = new SqlCommand("sales.ReadOrderStatus", connection);
        command.CommandType = CommandType.StoredProcedure;
        command.Parameters.AddWithValue("@OrderId", 7);
        command.ExecuteNonQuery();
    }
}

public sealed record InvoiceSummary(int Value);
