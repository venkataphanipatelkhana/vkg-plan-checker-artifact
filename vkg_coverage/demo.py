"""Demo of the default final-validated SET pipeline."""
from .restricted import Engine,Descriptor,plan_for

def main():
    e=Engine();print('activation:',e.activate())
    try:
        for caller in ('a','b','ab','empty'):
            d=Descriptor();admission=e.admit(plan_for(e,d,caller),d,caller)
            result=e.execute(admission.envelope)
            print(caller,result.decision.status,sorted(tuple(v.value for v in row) for row in result.rows or ()))
    finally:e.store.close()
if __name__=='__main__':main()
