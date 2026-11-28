"use client";
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid } from "recharts";
export function TrafficChart({ rows }: { rows: Array<Record<string, unknown>> }) {
  const data=rows.map((r,i)=>({label:String(r.minute??i),requests:Number(r.requests??0),blocked:Number(r.blocked??0)}));
  return <div aria-label="Request traffic chart" role="img" style={{width:"100%",height:260}}><ResponsiveContainer><AreaChart data={data}><defs><linearGradient id="traffic" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="#1769e0" stopOpacity={.22}/><stop offset="95%" stopColor="#1769e0" stopOpacity={0}/></linearGradient></defs><CartesianGrid strokeDasharray="3 3"/><XAxis dataKey="label" hide/><YAxis/><Tooltip/><Area type="monotone" dataKey="requests" stroke="#1769e0" fill="url(#traffic)"/><Area type="monotone" dataKey="blocked" stroke="#c34452" fill="none"/></AreaChart></ResponsiveContainer></div>;
}
