# Tests — graphhound

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**38 tests total.**

## tests.test_cli.CliTests

- `test_choke_json`
- `test_example_dataset_loads_and_has_exposure`
- `test_gen_deterministic_and_valid`
- `test_gen_out_file`
- `test_missing_file_exit_1`
- `test_no_command_exit_2`
- `test_paths_all_json`
- `test_paths_command`
- `test_paths_unreachable_exit_1`
- `test_unknown_node_exit_1`
- `test_whatif_remove_edge`
- `test_whatif_remove_node`

## tests.test_cli.MaxCostTests

- `test_max_cost_boundary_equal_included`
- `test_max_cost_excludes_shortest_path`
- `test_max_cost_filters_all_paths`
- `test_max_cost_invalid_values_exit_2`
- `test_max_cost_json_reports_filter`

## tests.test_graph.ChokeTests

- `test_choke_cost_increase_on_reroute`
- `test_choke_ranks_critical_node_first`

## tests.test_graph.GraphTests

- `test_all_paths_enumerates_and_sorts`
- `test_all_paths_respects_limit_and_depth`
- `test_betweenness_line_graph`
- `test_bfs_prefers_fewest_hops`
- `test_count_shortest_paths_sigma`
- `test_dijkstra_prefers_cheap_route`
- `test_exposure`
- `test_unreachable_returns_none`

## tests.test_model.ModelTests

- `test_bad_weight_rejected`
- `test_canonical_form_and_case_insensitive_resolve`
- `test_duplicate_edges_deduped`
- `test_duplicate_node_rejected`
- `test_explicit_targets_override`
- `test_owned_sources_take_precedence`
- `test_self_loop_rejected`
- `test_shorthand_members_expand`
- `test_unknown_edge_type_rejected`
- `test_unknown_node_rejected`
- `test_without_removes_incident_edges`
