import importlib.util
from pathlib import Path
P=Path(__file__).parents[1]/"misc"/"demo4_bulk_assess.py"
S=importlib.util.spec_from_file_location("assessment",P); M=importlib.util.module_from_spec(S); S.loader.exec_module(M)
def test_ranks_public_and_excludes_control_and_private():
    rows=M.parse_rows(["8.8.8.8\t40\t2\t443\t2026-01-01\t2026-01-02", "100.68.1.2\t999\t1\t443\t2026-01-01\t2026-01-02", "10.0.0.2\t999\t1\t443\t2026-01-01\t2026-01-02"])
    assert rows==[{"destination":"8.8.8.8","observations":40,"flow_rows":2,"ports":"443","first_seen":"2026-01-01","last_seen":"2026-01-02"}]
def test_invalid_input_is_ignored():
    assert M.parse_rows(["unrelated","bad\t4\t1\t80\ta\tb"])==[]
