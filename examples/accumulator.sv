module accumulator #(
  parameter int Width = 16
) (
  input logic clk,
  input logic rst_n,
  input logic en,
  input logic [Width-1:0] data,
  output logic [Width-1:0] sum
);
  always_ff @(posedge clk) begin
    if (!rst_n) sum <= '0;
    else if (en) sum <= sum + data;
  end
endmodule
