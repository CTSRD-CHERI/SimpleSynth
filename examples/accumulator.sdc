create_clock -name clk -period 5 [get_ports clk]
set_input_delay -clock clk 0.5 [get_ports {rst_n en data*}]
set_output_delay -clock clk 0.5 [get_ports {sum*}]
