package bench;
import java.util.*;
import java.net.*;
import org.openjdk.jmh.annotations.*;
@State(Scope.Thread)
public class Isolated {
 @Param({"Firewall","FirewallBucket","JettyBucket","SpringBucket","GuardianBucket","jCasbinBucket"}) public String variant;
 CidrLookup.Lookup fn;
 String[] ips=new String[4096];
 int cursor;
 @Setup public void setup() throws Exception {
  var rules=CidrLookup.rules(100000);
  if(variant.equals("Firewall")) fn=CidrLookup.build("Firewall", rules);
  else {
   Map<Integer,List<String>> groups=new HashMap<>();
   for(String rule:rules) groups.computeIfAbsent(bucket(rule.split("/")[0]),k->new ArrayList<>()).add(rule);
   CidrLookup.Lookup[] arr=new CidrLookup.Lookup[4096];
   groups.forEach((k,v)->arr[k]=CidrLookup.build(variant.replace("Bucket",""),v));
   fn=ip->{var group=arr[bucket(ip)];return group!=null && group.contains(ip);};
  }
  var rng=new Random(20261225);
  for(int i=0;i<4096;i+=2){
    int idx=rng.nextInt(100000);
    ips[i]=CidrLookup.address(idx,rng.nextInt(64));
    ips[i+1]=CidrLookup.address(idx,64+rng.nextInt(64));
    if(!fn.contains(ips[i])||fn.contains(ips[i+1])) throw new AssertionError();
  }
 }
 // Benchmark-only partition. All generated networks are /26 inside 10/8.
 static int bucket(String ip) throws UnknownHostException {
  byte[] b=InetAddress.getByName(ip).getAddress();
  if(b.length!=4||b[0]!=10) throw new IllegalArgumentException(ip);
  return (b[1]&255)*16+((b[2]&255)>>>4);
 }
 @Benchmark public boolean match() throws Exception {return fn.contains(ips[cursor++ & 4095]);}
}
