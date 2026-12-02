import { GoogleGenAI } from '@google/genai';

let cachedClient: GoogleGenAI | null = null;
let cachedKey: string | undefined;

export function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== 'MY_GEMINI_API_KEY');
}

export function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
  }
  if (!cachedClient || cachedKey !== apiKey) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
    cachedKey = apiKey;
  }
  return cachedClient;
}

export async function embedTextWithGemini(texts: string[]): Promise<number[][]> {
  const ai = getGeminiClient();
  const vectors: number[][] = [];
  // Batch in chunks of 16 to keep requests responsive
  for (let i = 0; i < texts.length; i += 16) {
    const batch = texts.slice(i, i + 16);
    const result = await ai.models.embedContent({
      model: 'gemini-embedding-2',
      contents: batch,
    });
    if (!result.embeddings || result.embeddings.length === 0) {
      throw new Error('Gemini embedding response returned empty vectors.');
    }
    for (const emb of result.embeddings) {
      if (!emb.values) {
        throw new Error('Missing embedding vector values.');
      }
      vectors.push(emb.values);
    }
  }
  return vectors;
}
