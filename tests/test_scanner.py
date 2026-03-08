"""Tests for NetRecon scanner functionality."""

import asyncio
import pytest
from netrecon.scanner import Scanner
from netrecon.utils import parse_targets, parse_ports

class TestUtils:
    """Test utility functions."""
    
    def test_parse_single_target(self):
        targets = parse_targets("192.168.1.1")
        assert targets == ["192.168.1.1"]
    
    def test_parse_multiple_targets(self):
        targets = parse_targets("192.168.1.1,192.168.1.2")
        assert set(targets) == {"192.168.1.1", "192.168.1.2"}
    
    def test_parse_self_test(self):
        targets = parse_targets("--self-test")
        assert targets == ["127.0.0.1"]
    
    def test_parse_ports_list(self):
        ports = parse_ports("80,443,8080")
        assert set(ports) == {80, 443, 8080}
    
    def test_parse_port_range(self):
        ports = parse_ports("80-85")
        assert set(ports) == {80, 81, 82, 83, 84, 85}
    
    def test_parse_top_100_ports(self):
        ports = parse_ports(None, 100)
        assert len(ports) == 100
        assert 80 in ports
        assert 443 in ports

class TestScanner:
    """Test scanner functionality."""
    
    @pytest.mark.asyncio
    async def test_scanner_creation(self):
        scanner = Scanner(timeout=1.0, max_concurrent=50)
        assert scanner.timeout == 1.0
        assert scanner.max_concurrent == 50
    
    @pytest.mark.asyncio
    async def test_scan_localhost_self_test(self):
        scanner = Scanner(timeout=1.0, max_concurrent=50)
        
        # Test scanning localhost (should always work)
        results = await scanner.scan_targets(["127.0.0.1"], [22, 80], show_progress=False)
        
        assert "127.0.0.1" in results
        assert len(results["127.0.0.1"].all_results) == 2
        
        # At least one port should be in a determined state
        determined_states = ["open", "closed", "filtered"]
        for result in results["127.0.0.1"].all_results:
            assert result.state in determined_states
            assert result.host == "127.0.0.1"
            assert result.port in [22, 80]
    
    @pytest.mark.asyncio
    async def test_self_test(self):
        scanner = Scanner(timeout=1.0, max_concurrent=50)
        
        # Self-test should complete without errors
        success = await scanner.self_test()
        assert isinstance(success, bool)
        # Note: success may be True or False depending on what's running on localhost

if __name__ == "__main__":
    pytest.main([__file__])