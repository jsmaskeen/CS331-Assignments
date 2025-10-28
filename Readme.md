# CS 331 Assignment 2

## Team:
- Jaskirat Singh Maskeen (23110146)
- Karan Sagar Gandhi (23110157)

Following are instructions to run with a some outputs each task.

Note: By default all PCAPS in [`host_pcaps`](./host_pcaps/) have RD (Recursion Desired) flag as 1. 

We have implemented both recursive and iterative resolver.

So our part E shows the outputs in case of iterative resolver.

## Report: [`Report_23110_146_157.pdf`](./Report_23110_146_157.pdf) 

## Task: DNS Query Resolution [100 pts.]

### A [20 pts.]:

```sh
$ make a
```

### B [10 pts.]: 

```sh
$ make b
```

#### Without Cache:

![](./images/B_1%20without%20cache.png)

#### With Cache:

![](./images/B_1%20with%20cache.png)

### C [10 pts.]: 

```sh
$ make c
```

![](./images/C_1.png)

### D [60 pts.]: 

```sh
$ make d_no_cache
$ make d_plots_no_cache
```

#### Logs:

##### No cache: [`DNS_resolver_no_cache.log`](./logs/DNS_resolver_no_cache.log)

##### With cache: [`DNS_resolver_cache.log`](./logs/DNS_resolver_cache.log)

#### No cache

![](./images/D_1%20no%20cache.png)

#### With Cache

##### 1st Run

![](./images/D_1%20with%20cache%201st%20run.png)

##### 2nd Run

![](./images/D_1%20with%20cache%202nd%20run.png)


#### H1's first 10 URLs

![](./h1_overall_10urls.png)

## Task: Bonus [5 pts.]

### E [2.5 pts.]: 

```sh
$ make e
```

#### With cache Run 1

![](./images/E_1%20with%20cache%201st%20run.png)


#### With cache Run 2

![](./images/E_1%20with%20cache%202nd%20run.png)

### F [2.5 pts.]: 

```sh
$ make d_cache
```

`With cache` images attached above.