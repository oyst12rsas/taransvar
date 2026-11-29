import importlib.util
from pathlib import Path
P=Path(__file__).parents[1]/"misc"/"demo4_bulk_assess.py"
S=importlib.util.spec_from_file_location("assessment",P); M=importlib.util.module_from_spec(S); S.loader.exec_module(M)
def test_ranks_public_and_excludes_control_and_private():
    rows=M.assess(["dst=8.8.8.8 bytes=10","dst=8.8.8.8 bytes=30","dst=100.68.1.2 bytes=999","dst=10.0.0.2 bytes=999"])
    assert rows==[{"destination":"8.8.8.8","bytes":40,"flows":2}]
def test_invalid_input_is_ignored():
    assert M.assess(["unrelated","dst=bad bytes=4"])==[]
