"""End-to-end tests for the Solidity → Resol compiler."""

import unittest
from pathlib import Path

from resolver.compiler import compile_solidity


FIXTURES = Path(__file__).parent / "fixtures"


class TestCounterCompilation(unittest.TestCase):
    """Test compilation of Counter.sol."""

    @classmethod
    def setUpClass(cls):
        cls.output = compile_solidity(FIXTURES / "Counter.sol")

    def test_contract_header(self):
        self.assertIn("contract Counter {", self.output)

    def test_storage_field(self):
        self.assertIn("count:UInt;", self.output)

    def test_constructor(self):
        self.assertIn("constructor(", self.output)
        # Constructor writes initial value
        self.assertIn("let count_1:UInt = 0", self.output)
        self.assertIn("write count_1 to count", self.output)

    def test_increment_method(self):
        self.assertIn("fun increment(", self.output)
        # Should read count and write count + 1
        self.assertIn("read count as count_0 at π_0", self.output)
        self.assertIn("let count_1:UInt = (count_0 + 1)", self.output)
        self.assertIn("write count_1 to count", self.output)

    def test_decrement_require(self):
        self.assertIn("fun decrement(", self.output)
        # require(count > 0) → assert
        self.assertIn("assert count_0 > 0", self.output)

    def test_get_returns(self):
        self.assertIn("fun get(", self.output)
        self.assertIn("UInt × Trace", self.output)

    def test_set_method(self):
        self.assertIn("fun set(newCount_0:UInt", self.output)
        self.assertIn("let count_1:UInt = newCount_0", self.output)
        self.assertIn("write count_1 to count", self.output)

    def test_trace_threading(self):
        # All methods should start with π_0
        self.assertIn("π_0:Trace", self.output)
        # Effectful methods produce π_1
        self.assertIn("π_1", self.output)


class TestSimpleTokenCompilation(unittest.TestCase):
    """Test compilation of SimpleToken.sol."""

    @classmethod
    def setUpClass(cls):
        cls.output = compile_solidity(FIXTURES / "SimpleToken.sol")

    def test_mapping_type(self):
        self.assertIn("balances:Map(Addr, UInt)", self.output)

    def test_mapping_update(self):
        # Functional map update syntax
        self.assertIn("◁", self.output)

    def test_event_emission(self):
        self.assertIn("emit Call(this, Transfer)", self.output)

    def test_require_assertion(self):
        self.assertIn("assert balances_0[msg.sender] >= amount_0", self.output)

    def test_trace_advances_through_calls(self):
        # Transfer function: write, write, emit = 3 trace steps
        self.assertIn("π_1", self.output)
        self.assertIn("π_2", self.output)
        self.assertIn("π_3", self.output)


class TestControlFlowCompilation(unittest.TestCase):
    """Test compilation of ControlFlow.sol."""

    @classmethod
    def setUpClass(cls):
        cls.output = compile_solidity(FIXTURES / "ControlFlow.sol")

    def test_if_else_with_join(self):
        self.assertIn("if (x_0 > 10) then", self.output)
        self.assertIn("else", self.output)
        self.assertIn("join", self.output)
        # Trace phi
        self.assertIn("Φ(π_1, π_2)", self.output)

    def test_while_loop(self):
        self.assertIn("while", self.output)
        # Loop header with phi bindings
        self.assertIn("Φ(", self.output)

    def test_for_loop_desugared(self):
        # For loop should be lowered to init + while
        # Should have let i_0 = 0 and a while header
        self.assertIn("let i_0:UInt = 0", self.output)
        self.assertIn("while", self.output)


if __name__ == "__main__":
    unittest.main()
