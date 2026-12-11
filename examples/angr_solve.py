"""Opt-in symbolic execution template. Requires angr; addresses come from your analysis.
Usage: python examples/angr_solve.py ./challenge 0x401234 --avoid 0x401290
"""
import argparse
import angr
parser=argparse.ArgumentParser()
parser.add_argument('binary');parser.add_argument('find',type=lambda x:int(x,0));parser.add_argument('--avoid',type=lambda x:int(x,0),action='append',default=[])
args=parser.parse_args()
project=angr.Project(args.binary,auto_load_libs=False)
state=project.factory.entry_state()
sim=project.factory.simulation_manager(state)
sim.explore(find=args.find,avoid=args.avoid)
if sim.found:print(repr(sim.found[0].posix.dumps(0)))
else:print('No solution found under this model. Adjust entry state, input model, or addresses.')
