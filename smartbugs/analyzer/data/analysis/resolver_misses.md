# Resolver Misses on SmartBugs Parsed Results

## Summary

- Total Resolver samples: 143
- Resolver detections (non-empty findings): 126
- Resolver misses (empty findings): 17
- Miss rate: 11.9%

## Misses by Category

### Access Control (2/18, 11.1%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| simple_suicide.sol | 1.082 | 0 | true | no findings in successful run |
| unprotected0.sol | 1.071 | 0 | true | no findings in successful run |

### Arithmetic (1/15, 6.7%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| integer_overflow_benign_1.sol | 0.974 | 0 | true | no findings in successful run |

### Unchecked Calls (7/52, 13.5%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| 0x0cbe050f75bc8f8c2d6c0d249fea125fd6e1acc9.sol | 0.906 | 0 | true | no findings in successful run |
| 0x524960d55174d912768678d8c606b4d50b79d7b1.sol | 1.067 | 0 | true | no findings in successful run |
| 0x52d2e0f9b01101a59b38a3d05c80b7618aeed984.sol | 1.001 | 0 | true | no findings in successful run |
| 0xf2570186500a46986f3139f65afedc2afe4f445d.sol | 0.962 | 0 | true | no findings in successful run |
| 0xf29ebe930a539a60279ace72c707cba851a57707.sol | 0.919 | 0 | true | no findings in successful run |
| etherpot_lotto.sol | 1.004 | 0 | true | no findings in successful run |
| mishandled.sol | 0.925 | 0 | true | no findings in successful run |

### Bad Randomness (3/8, 37.5%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| blackjack.sol | 1.101 | 0 | true | no findings in successful run |
| lottery.sol | 0.960 | 0 | true | no findings in successful run |
| random_number_generator.sol | 0.986 | 0 | true | no findings in successful run |

### Denial of Service (2/6, 33.3%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| dos_address.sol | 0.953 | 0 | true | no findings in successful run |
| dos_simple.sol | 1.039 | 0 | true | no findings in successful run |

### Time Manip. (2/5, 40.0%)

| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |
|---|---:|---:|---:|---|
| lottopollo.sol | 0.968 | 0 | true | no findings in successful run |
| timed_crowdsale.sol | 0.931 | 0 | true | no findings in successful run |
