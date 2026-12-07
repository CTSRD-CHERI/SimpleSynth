`include "axi/typedef.svh"

package simple_synth_tagctl_types;
  typedef logic [63:0] addr_t;
  typedef logic [63:0] data_t;
  typedef logic [7:0] strb_t;
  typedef logic [5:0] slave_id_t;
  typedef logic [6:0] master_id_t;
  typedef logic [0:0] user_t;

  `AXI_TYPEDEF_ALL(slave, addr_t, slave_id_t, data_t, strb_t, user_t)
  `AXI_TYPEDEF_ALL(master, addr_t, master_id_t, data_t, strb_t, user_t)
endpackage

module simple_synth_tagctl
  import simple_synth_tagctl_types::*;
#(
  parameter int unsigned MaxTransactions = 8,
  parameter int unsigned OutstandingReadBeats = 64,
  parameter int unsigned RootFlitBits = 64,
  parameter int unsigned LeafFlitBits = 4
) (
  input logic clk_i,
  input logic rst_ni,
  input slave_req_t config_req_i,
  output slave_resp_t config_resp_o,
  input slave_req_t tagged_req_i,
  output slave_resp_t tagged_resp_o,
  output master_req_t memory_req_o,
  input master_resp_t memory_resp_i
);
  axi_tagctrl_top #(
    .grouping_factor(256),
    .root_flit_bits(RootFlitBits),
    .leaf_flit_bits(LeafFlitBits),
    .max_trans(MaxTransactions),
    .max_outstanding_r_flits(OutstandingReadBeats),
    .slv_req_t(slave_req_t),
    .slv_resp_t(slave_resp_t),
    .mst_req_t(master_req_t),
    .mst_resp_t(master_resp_t)
  ) i_tag_controller (
    .clk_i,
    .rst_ni,
    .test_i(1'b0),
    .config_sub_req_i(config_req_i),
    .config_sub_resp_o(config_resp_o),
    .tagged_sub_req_i(tagged_req_i),
    .tagged_sub_resp_o(tagged_resp_o),
    .untagged_mgr_req_o(memory_req_o),
    .untagged_mgr_resp_i(memory_resp_i)
  );
endmodule
