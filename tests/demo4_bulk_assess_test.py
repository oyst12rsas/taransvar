import hashlib, importlib.util, json, pathlib, subprocess, tempfile, unittest
ROOT=pathlib.Path(__file__).parents[1]
SPEC=importlib.util.spec_from_file_location("assessment",ROOT/"misc/demo4_bulk_assess.py")
M=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(M)
LINES=["8.8.8.8\t40\t2\t443,80\t2026-01-01 00:00:00\t2026-01-02 00:00:00",
       "1.1.1.1\t9\t1\t53\t2026-01-01 00:00:00\t2026-01-02 00:00:00"]
PHP="require $argv[1]; echo json_encode(bulkCanonical(json_decode(stream_get_contents(STDIN),true)));"

def server_text(body):
    out=subprocess.run(["php","-r",PHP,"--",str(ROOT/"html/script/demo4BulkLib.php")],
        input=body,capture_output=True,text=True,check=True).stdout
    return json.loads(out)

class BulkAssessmentTest(unittest.TestCase):
    def test_ranks_public_and_excludes_control_and_private(self):
        rows=M.parse_rows([LINES[0],"100.68.1.2\t999\t1\t443\ta\tb","10.0.0.2\t999\t1\t443\ta\tb"])
        self.assertEqual([r["destination"] for r in rows],["8.8.8.8"])
    def test_invalid_input_is_ignored(self):
        self.assertEqual(M.parse_rows(["unrelated","bad\t4\t1\t80\ta\tb"]),[])
    def test_server_accepts_hash_of_a_real_report(self):
        with tempfile.NamedTemporaryFile("w",suffix=".tsv") as f:
            f.write("\n".join(LINES)+"\n"); f.flush()
            out=subprocess.run(["python3",str(ROOT/"misc/demo4_bulk_assess.py"),"--input",f.name],
                capture_output=True,text=True,check=True).stdout
        report=json.loads(out)
        self.assertEqual(len(report["candidates"]),2)
        text=server_text(json.dumps(report["candidates"]))
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(),report["policy_hash"])
    def test_changed_report_does_not_match(self):
        rows=M.parse_rows(LINES); good=M.policy_text(rows); rows[0]["observations"]+=1
        self.assertNotEqual(server_text(json.dumps(rows)),good)
    def test_empty_list_and_bad_row(self):
        self.assertEqual(server_text("[]"),M.policy_text([]))
        self.assertIsNone(server_text("[1]"))

if __name__=="__main__": unittest.main()
